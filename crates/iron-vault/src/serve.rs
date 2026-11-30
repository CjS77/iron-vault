// SPDX-License-Identifier: MPL-2.0
//! `iron-vault serve`: the service's entry point. [`run`] starts the service in this order:
//!
//! ```text
//! 1. create the runtime directory, and in development the config and state directories, where missing
//! 2. check the trusted paths                         refuse to start on an unsafe one (§4)
//! 3. take the directory locks, sweep stale temp files
//! 4. take the sockets systemd passed                 before the async runtime starts any thread
//! 5. start the service context, Locked               with the provisional request listeners
//! 6. unlock from the host unlock handoff             Protected and Container profiles only
//! 7. evaluate the recovery reminder                  then once a day
//! 8. bind the admin socket and serve it              SIGHUP reloads the config (§12)
//! 9. stop the service                                on SIGTERM, SIGINT or a failed log write
//! ```
//!
//! See [spec §4][s4] and [§12][s12].
//!
//! [s4]: ../../../design/iron-vault-specification.md#4-installation-and-ownership
//! [s12]: ../../../design/iron-vault-specification.md#12-configuration-approval-and-reload

use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use iron_vault::admin::dispatch::Handlers;
use iron_vault::admin::principal::AdminPrincipals;
use iron_vault::admin::server::{AdminServer, Limits};
use iron_vault::admin::socket::AdminSocket;
use iron_vault::config_check::UpstreamSettings;
use iron_vault::deployment::{DeploymentProfile, OVERFLOW_UID_FILE, PASSWD_FILE, PasswdSource};
use iron_vault::hardening::HardeningReport;
use iron_vault::logging::{LogFailure, LogSwitch};
use iron_vault::service_context::{ServiceContext, ServiceLocks, ServiceSetup};
use iron_vault::socket_activation::{ActivationEnv, PassedSockets};
use iron_vault::trusted_path_report::{self, ServicePaths, TrustedPathReport};
use iron_vault::unlock_handoff::HANDOFF_PATH;
use iron_vault_store::OsFs;
use tokio::signal::unix::{SignalKind, signal};

/// Runs the service of the installation at `paths`, logging through `log`, until it is told to stop, or until a log
/// write fails: the service never runs without its audit log, so that stops it as SIGTERM does and then fails the run.
pub fn run(paths: &ServicePaths, hardening: HardeningReport, log: LogSwitch) -> anyhow::Result<()> {
    let log_failure = log.failure().clone();
    let runtime_dir = paths
        .runtime_dir
        .as_deref()
        .context("this deployment names no runtime directory for the admin socket")?;
    // In a packaged install the service manager has already created the runtime directory; a development install has
    // nothing else to make it. At `0711` other accounts may search it, so they can reach a request socket inside it, but
    // never list or write it, so none can put its own socket there (§7). The admin socket in it stays `0600` and
    // peer-checked. In development it sits in the user's `0700` `$XDG_RUNTIME_DIR`, so other accounts still cannot
    // reach it; development gives no isolation from other accounts' callers anyway.
    create_dir(runtime_dir, 0o711, "runtime")?;
    create_config_dir(paths)?;
    create_state_dir(paths)?;
    check_trusted_paths(paths)?;
    let locks = ServiceLocks::acquire(paths)?;
    locks.sweep_stale_temps(&OsFs);
    let provisional = locks.unverified_listeners(&OsFs);
    // `listenfd` edits the environment as it takes the sockets, so taking them runs before the runtime starts a thread.
    let passed = take_passed_sockets();
    let setup = ServiceSetup {
        paths: paths.clone(),
        fs: OsFs,
        accounts: PasswdSource::new(Path::new(PASSWD_FILE), paths, Path::new(OVERFLOW_UID_FILE))?,
        upstream: UpstreamSettings::new(paths.profile, paths.owner),
        hardening,
        log,
    };
    // Everything that can fail or be interrupted comes before binding the admin socket, so once its file exists the
    // server owns it and removes it on every exit.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (stop, hangup) = {
        let _context = runtime.enter();
        (stop_signal(log_failure.clone())?, signal(SignalKind::hangup())?)
    };
    runtime.block_on(async {
        let service = Arc::new(ServiceContext::start(locks, setup, &provisional, passed)?);
        // Before the admin socket opens, so no `unlock` can race the handoff.
        service.unlock_at_start(Path::new(HANDOFF_PATH)).await;
        // The first evaluation comes before the admin socket opens, so a due reminder is the first thing the owner can see.
        service.evaluate_recovery_reminder().await;
        let daily = Arc::clone(&service);
        tokio::spawn(async move { daily.remind_daily().await });
        let principals = AdminPrincipals::new(paths.profile, paths.owner.uid);
        let server = AdminServer::new(principals, Handlers::for_service(&service), Limits::default()).with_log_failure(log_failure.clone());
        let socket = AdminSocket::bind(runtime_dir, paths.owner)?;
        tokio::spawn(reload_on_sighup(hangup, Arc::clone(&service)));
        tracing::info!("admin socket listening at {}", socket.path().display());
        let served = server.serve(socket, stop).await;
        service.stop().await;
        served.map_err(anyhow::Error::from)
    })?;
    tracing::info!("stopped");
    anyhow::ensure!(!log_failure.is_tripped(), "stopped because a log write failed");
    Ok(())
}

/// Takes the sockets systemd passed, each held until a listener of its name adopts it, even one the unverified config
/// does not name. Variables that cannot be trusted to name each socket are logged at WARN and nothing is taken, so the
/// service still starts; the listeners are then bound where the profile allows it, or stay closed.
fn take_passed_sockets() -> PassedSockets {
    PassedSockets::take(&ActivationEnv::from_process(), std::process::id()).unwrap_or_else(|error| {
        tracing::warn!("no socket taken from systemd: {error}");
        PassedSockets::default()
    })
}

/// Creates `dir` at `mode` when it is missing, naming it by `purpose` in the error.
fn create_dir(dir: &Path, mode: u32, purpose: &str) -> anyhow::Result<()> {
    match DirBuilder::new().mode(mode).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            Err(e).with_context(|| format!("cannot create the {purpose} directory {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// Creates a development install's config directory, and any missing parents, at `0700`, because `$XDG_CONFIG_HOME` may
/// not exist yet. An existing directory is left as it is, and so is a file or broken symlink in its place, so the
/// trusted-path check refuses each by path. A packaged install's directory belongs to the package, which creates it with
/// that mode for the service account, so the service never does.
fn create_config_dir(paths: &ServicePaths) -> anyhow::Result<()> {
    let (DeploymentProfile::Development, Some(dir)) = (paths.profile, paths.config.parent()) else {
        return Ok(());
    };
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            Err(e).with_context(|| format!("cannot create the config directory {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// Creates a development install's state directory, and any missing parents, at `0700`. `$XDG_STATE_HOME` may not exist
/// yet and the XDG specification allows `0700` for what is created. An existing directory is left as it is, so a wrong
/// mode is refused by the trusted-path check, not repaired. A packaged install's directory belongs to the package
/// ([§4](../../../design/iron-vault-specification.md#4-installation-and-ownership)), so the protected profile never
/// creates it.
fn create_state_dir(paths: &ServicePaths) -> anyhow::Result<()> {
    if paths.profile != DeploymentProfile::Development {
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.state_dir)
        .with_context(|| format!("cannot create the state directory {}", paths.state_dir.display()))
}

/// Refuses to start when a path the service reads before it unlocks anything is untrusted
/// ([§4](../../../design/iron-vault-specification.md#4-installation-and-ownership): "refuse an unsafe installation and
/// explain which path failed"), and logs each path caution.
fn check_trusted_paths(paths: &ServicePaths) -> anyhow::Result<()> {
    let report = TrustedPathReport::check(paths);
    trusted_path_report::log_cautions(&report);
    match report.refusal() {
        Some((entry, failure)) => Err(anyhow::anyhow!(
            "refusing to start: {} is not trusted: {failure}",
            entry.path.display()
        )),
        None => Ok(()),
    }
}

/// Completes on the first SIGTERM or SIGINT, or when a log write fails. The handlers are installed before serving
/// starts, so a stop request is never missed.
fn stop_signal(log_failure: LogFailure) -> io::Result<impl Future<Output = ()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => tracing::info!("stopping on SIGTERM"),
            _ = interrupt.recv() => tracing::info!("stopping on SIGINT"),
            // The record of this stop is likely lost with the log, so it is also written to stderr.
            () = log_failure.tripped() => eprintln!("iron-vault: stopping because a log write failed"),
        }
    })
}

/// Reloads the service on each SIGHUP, never by watching files
/// ([Q-5](../../../design/implementation-specification.md#22-product-decisions-and-resulting-behavior)). A SIGHUP
/// arriving while a change holds the service queues behind it. The task ends with the runtime when serving stops.
async fn reload_on_sighup(mut hangup: tokio::signal::unix::Signal, service: Arc<ServiceContext>) {
    while hangup.recv().await.is_some() {
        tracing::info!("reloading on SIGHUP");
        // A refusal is logged by `reload`; a failed check by the check itself.
        let _ = service.reload().await;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use iron_vault::path_metadata::{self, CollectError};
    use iron_vault::trusted_path::{self, ExpectedOwner, Mode, PathComponent, Problem, TrustedPathRule, UnsafePath};
    use iron_vault::trusted_path_report::PathFailure;

    use super::*;

    /// A fresh `0755` directory under the system temp directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!("iv-serve-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("scratch");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod scratch");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn owner() -> ExpectedOwner {
        ExpectedOwner {
            uid: rustix::process::getuid().as_raw(),
        }
    }

    fn paths(profile: DeploymentProfile, state_dir: &Path) -> ServicePaths {
        ServicePaths {
            profile,
            owner: owner(),
            config: state_dir.join("config/config.toml"),
            state_dir: state_dir.to_path_buf(),
            runtime_dir: None,
        }
    }

    /// The paths of an installation whose config directory is `config_dir`.
    fn config_paths(profile: DeploymentProfile, config_dir: &Path) -> ServicePaths {
        ServicePaths {
            config: config_dir.join("config.toml"),
            ..paths(profile, config_dir)
        }
    }

    /// What the config directory rule says of `config_dir`, with the directories above `root` as [`chain_beside_tmp`] shows
    /// them.
    fn check_config_dir(root: &Path, config_dir: &Path) -> Result<(), UnsafePath> {
        let chain = chain_beside_tmp(root, config_dir);
        trusted_path::check(TrustedPathRule::ConfigDir, DeploymentProfile::Development, owner(), &chain)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    /// The chain to `path` with the root-owned sticky directories above `root` shown as private `0755`, so only
    /// what is in `root` can fail the check.
    fn chain_beside_tmp(root: &Path, path: &Path) -> Vec<PathComponent> {
        path_metadata::collect(path)
            .expect("collect")
            .into_iter()
            .map(
                |component| match root.starts_with(&component.path) && component.uid == 0 && component.mode.bits() & 0o1000 != 0 {
                    true => PathComponent {
                        mode: Mode::new(0o755),
                        ..component
                    },
                    false => component,
                },
            )
            .collect()
    }

    #[tokio::test]
    async fn a_failed_log_write_completes_the_stop_future() {
        let failure = LogFailure::default();
        let stop = stop_signal(failure.clone()).expect("signals");
        failure.trip();
        assert!(tokio::time::timeout(std::time::Duration::from_secs(5), stop).await.is_ok());
    }

    #[test]
    fn development_creates_the_state_directory_and_its_parents_at_0700() {
        let root = Scratch::new();
        let state = root.0.join("state-home/iron-vault");
        create_state_dir(&paths(DeploymentProfile::Development, &state)).expect("create");
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(state.parent().expect("parent")), 0o700);
    }

    #[test]
    fn protected_never_creates_the_state_directory_and_the_check_names_it() {
        let root = Scratch::new();
        let state = root.0.join("iron-vault");
        let paths = paths(DeploymentProfile::Protected, &state);
        create_state_dir(&paths).expect("no-op");
        assert!(!state.exists());
        let report = TrustedPathReport::check(&paths);
        let entry = report
            .entries
            .iter()
            .find(|e| e.rule == TrustedPathRule::StateDir)
            .expect("state entry");
        assert_eq!(entry.path, state);
        assert!(matches!(
            &entry.outcome,
            Err(PathFailure::Uncollected(CollectError::Io { path, kind: io::ErrorKind::NotFound })) if *path == state
        ));
    }

    #[test]
    fn an_existing_state_directory_keeps_its_mode_and_is_refused_for_it() {
        let root = Scratch::new();
        let state = root.0.join("iron-vault");
        fs::create_dir(&state).expect("mkdir");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).expect("chmod");
        create_state_dir(&paths(DeploymentProfile::Development, &state)).expect("create");
        assert_eq!(mode(&state), 0o755);
        let chain = chain_beside_tmp(&root.0, &state);
        let refused = trusted_path::check(TrustedPathRule::StateDir, DeploymentProfile::Development, owner(), &chain);
        let problem = Problem::WrongMode {
            found: Mode::new(0o755),
            expected: Mode::new(0o700),
        };
        assert_eq!(refused, Err(UnsafePath { path: state, problem }));
    }

    #[test]
    fn development_creates_the_config_directory_and_its_parents_at_0700() {
        let root = Scratch::new();
        let config = root.0.join("home/config-home/iron-vault");
        create_config_dir(&config_paths(DeploymentProfile::Development, &config)).expect("create");
        let created = config.ancestors().take_while(|dir| *dir != root.0);
        assert_eq!(created.map(mode).collect::<Vec<_>>(), [0o700; 3]);
        assert_eq!(check_config_dir(&root.0, &config), Ok(()));
    }

    #[test]
    fn only_development_creates_the_config_directory() {
        let root = Scratch::new();
        let home = root.0.join("config-home");
        [DeploymentProfile::Protected, DeploymentProfile::Container]
            .into_iter()
            .for_each(|profile| {
                create_config_dir(&config_paths(profile, &home.join("iron-vault"))).expect("no-op");
                assert!(!home.exists(), "{profile:?}");
            });
    }

    #[test]
    fn an_existing_config_directory_keeps_its_mode_and_is_refused_for_it() {
        let root = Scratch::new();
        let config = root.0.join("iron-vault");
        fs::create_dir(&config).expect("mkdir");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).expect("chmod");
        create_config_dir(&config_paths(DeploymentProfile::Development, &config)).expect("create");
        assert_eq!(mode(&config), 0o755);
        let problem = Problem::WrongMode {
            found: Mode::new(0o755),
            expected: Mode::new(0o700),
        };
        assert_eq!(check_config_dir(&root.0, &config), Err(UnsafePath { path: config, problem }));
    }

    #[test]
    fn a_file_or_broken_symlink_at_the_config_directory_is_left_for_the_trusted_path_check() {
        let root = Scratch::new();
        let (file, link, missing) = (root.0.join("file"), root.0.join("link"), root.0.join("missing"));
        fs::write(&file, "").expect("write");
        symlink(&missing, &link).expect("symlink");

        create_config_dir(&config_paths(DeploymentProfile::Development, &file)).expect("left");
        let problem = Problem::NotADirectory;
        assert_eq!(
            check_config_dir(&root.0, &file),
            Err(UnsafePath {
                path: file.clone(),
                problem
            })
        );
        assert!(file.is_file());

        create_config_dir(&config_paths(DeploymentProfile::Development, &link)).expect("left");
        let kind = io::ErrorKind::NotFound;
        assert_eq!(path_metadata::collect(&link), Err(CollectError::Io { path: missing, kind }));
    }

    #[test]
    fn a_broken_symlink_above_the_config_directory_is_left_for_the_trusted_path_check() {
        let root = Scratch::new();
        let (link, missing) = (root.0.join("link"), root.0.join("missing"));
        symlink(&missing, &link).expect("symlink");
        let config = link.join("iron-vault");
        create_config_dir(&config_paths(DeploymentProfile::Development, &config)).expect("left");
        assert!(!missing.exists());
        let kind = io::ErrorKind::NotFound;
        assert_eq!(path_metadata::collect(&config), Err(CollectError::Io { path: missing, kind }));
    }

    #[test]
    fn a_config_directory_created_below_an_unsafe_parent_is_refused_for_the_parent() {
        let root = Scratch::new();
        let (shared, link) = (root.0.join("shared"), root.0.join("link"));
        fs::create_dir(&shared).expect("mkdir");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o757)).expect("chmod");
        fs::create_dir(root.0.join("target")).expect("mkdir");
        symlink("target", &link).expect("symlink");
        [(shared, Problem::WritableByOthers), (link, Problem::UntrustedSymlink)]
            .into_iter()
            .for_each(|(parent, problem)| {
                let before = mode(&parent);
                let config = parent.join("config-home/iron-vault");
                create_config_dir(&config_paths(DeploymentProfile::Development, &config)).expect("create");
                assert_eq!(mode(&parent), before, "{parent:?}");
                let refused = check_config_dir(&root.0, &config);
                assert_eq!(refused, Err(UnsafePath { path: parent, problem }));
            });
    }
}
