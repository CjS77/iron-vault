// SPDX-License-Identifier: MPL-2.0
//! The command line: one [`Cli`] parser for running the service (`serve`) and for the thin client commands
//! ([spec §5](../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)).
//!
//! A client command sends one admin request to the service over the admin socket and shows the answer. It never opens
//! vault files, calls a TPM or edits policy
//! ([spec §4](../../../design/iron-vault-specification.md#4-installation-and-ownership)): the service owns every
//! operation, and judges whoever connects, including over a socket forwarded with `--admin-socket`.
//!
//! ```text
//! argv ─→ Cli::try_from_args ─→ cli::<command> ─→ client ── admin request ────────────────→ service
//!              │                                    │     ←─ prompt, notice, reveal ───────
//!              └─ usage error: exit 2               │     ── owner input ─────────────────→
//!                                                   │     ←─ admin response ───────────────
//!                                                   ▼
//!                                stdout, stderr and an Exit: 0, 1, 3 or 4
//! ```
//!
//! `main` matches the parsed [`Command`] and calls the function of the same name here, such as [`add`] for `add`. That
//! function hands the request to `client`, which answers each prompt from the owner console: the terminal, or stdin when
//! it is piped. [`EXIT_CODES`] lists what each exit status means.
//!
//! **No argument ever takes a secret value.** Arguments end up in shell history, process listings and diagnostics,
//! where a prompted value must never appear
//! ([spec §5](../../../design/iron-vault-specification.md#5-service-and-cli-separation-of-concerns)). A command that
//! needs a secret has the service prompt for it over the admin protocol, and the CLI reads it from the terminal or
//! stdin. Diagnostics never echo a request's arguments either.

// The client's terminal handling uses rustix and tokio, which this crate depends on only on Linux.
#[cfg(target_os = "linux")]
mod approver_list;
#[cfg(target_os = "linux")]
mod caller_token;
#[cfg(target_os = "linux")]
mod client;
mod completions;
pub use completions::completions;
// Offline: it parses a config file and never contacts the service, so it is not Linux-only.
mod config_check;
pub use config_check::config_check;
#[cfg(target_os = "linux")]
mod console;
#[cfg(target_os = "linux")]
mod export;
mod forget_machine;
#[cfg(target_os = "linux")]
mod import;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod list;
// Generates the Linux package's man pages; test-only, so the release binary carries none of it.
#[cfg(test)]
mod man_page;
// Parsed on every platform, since clap builds `add`'s arguments everywhere.
mod provider;
pub use provider::ProviderArg;
use provider::ProviderParser;
#[cfg(target_os = "linux")]
mod recipient_add_recovery;
#[cfg(target_os = "linux")]
mod recipient_list;
// Generates the book's command reference; test-only, so the release binary carries none of it.
#[cfg(test)]
mod reference;
#[cfg(target_os = "linux")]
mod reset;
#[cfg(target_os = "linux")]
mod status;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::LazyLock;

use clap::builder::TypedValueParser;
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use iron_vault::admin::protocol::{MAX_ORIGINS, MAX_SCOPE_LEN, MAX_SCOPES, RequestedSignerKind};
use iron_vault::deployment;
use iron_vault_policy::{CredentialKind, Host, Port, parse_origin};

/// `--version` prints the binary's name, then this: the version and the enabled build features. A release check reads
/// the feature list, so it must come from the same place as the service's own report.
static VERSION: LazyLock<String> = LazyLock::new(deployment::version);

/// The `--help` epilogue. Scripts act on these numbers, so they are part of the interface.
const EXIT_CODES: &str = "\
Exit codes:
  0  success
  1  the service answered with an error
  2  usage error
  3  no answer from the service: it is not running, this account may not connect, the exchange failed, a prompt
     got no value, or a secret value the service sent could not be shown on a terminal; `reset` and `import` also
     exit 3, before they connect, when stdin is not a terminal or /dev/tty cannot be opened; `export` also
     exits 3 when the bundle it received is incomplete or cannot be kept
  4  `status`: the service answered, and it is not Ready; `list`: no vault is open, so the credentials are unknown";

/// The exit statuses listed in [`EXIT_CODES`]. Usage errors exit through clap, with its status 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The command succeeded.
    Success = 0,
    /// The service answered with an error response.
    CommandError = 1,
    /// The command was refused before anything was sent, such as a config file over the size limit.
    Usage = 2,
    /// No admin response came back.
    Unreachable = 3,
    /// `status` reached the service, which is in a state other than Ready; or `list` reached it with no vault open.
    NotReady = 4,
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit as u8)
    }
}

/// Iron Vault: a local proxy that holds API credentials so the programs that use them never do.
#[derive(Debug, Parser)]
#[command(
    name = "iron-vault",
    version = VERSION.as_str(),
    after_help = EXIT_CODES,
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Use the admin socket at PATH instead of this installation's, for example one forwarded over SSH. Every client
    /// command takes it; `serve` refuses it, because the service always binds its own installation's socket.
    #[arg(long, global = true, value_name = "PATH")]
    pub admin_socket: Option<PathBuf>,
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The binary's commands: the service itself, and the client commands it answers.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Run the service until SIGTERM or SIGINT.
    ///
    /// In a protected installation systemd starts it as the `iron-vault` service account, so you never run it yourself.
    /// It starts Locked: run `unlock` after each start.
    Serve {
        /// Write the log to stdout until an approved config names a destination, as the Docker image does. The service
        /// refuses it when stdout is the systemd journal.
        #[arg(long)]
        log_to_stdout: bool,
    },
    /// Check that the service is running and show its deployment profile.
    Ping,
    /// Show the service, vault, approval, memory protection, host unlock outcome and credential states, without
    /// secrets. A credential that needs login shows its cause (`refused` or `uncertain`) and the routes it makes
    /// unavailable, including a cause a refresh met since the last config check. When an approved listener did not
    /// open (a TLS key that does not match its certificate, an address in use, a socket directory that is missing), it
    /// adds a `Listeners not open:` section naming each listener and a short reason; the other listeners keep serving,
    /// and that alone does not change the exit code. It exits 4 when the service answers and is not Ready.
    Status,
    /// List every credential with its kind, permitted origins and standing, never a secret. An OAuth client shows its
    /// token endpoint's host and rotation; an OAuth account shows its client, the verified account's display name and
    /// issuer, and the granted scopes. The standing is healthy, damaged with its damage, needs login with its cause, or
    /// unusable with its cause. It needs an open vault, and exits 4 while none is open.
    List,
    /// Open the vault: the service prompts for the vault passphrase, read with echo off or from stdin.
    Unlock {
        /// Open the Locked vault with the recovery key instead, when the vault passphrase is forgotten, and set a new
        /// vault passphrase in the same step. The service prompts for the key, then the new passphrase twice. Run
        /// `lock` first if the service is Ready or Unavailable.
        #[arg(long)]
        recovery: bool,
    },
    /// Clear the vault identity and every cached secret from the service's memory, leaving it Locked.
    ///
    /// The lock lasts across restarts: run `unlock` to end it.
    Lock,
    /// Create the vault: the service prompts for the vault and approval passphrases, shows the recovery key once on the
    /// controlling terminal, and once you confirm you saved it, writes the vault and approves the initial config as
    /// version 1. It needs a controlling terminal, and leaves the service Locked.
    Init {
        /// Also enrol the identity in the unlock handoff as a recipient, so a restart unlocks with no owner present. The
        /// service refuses to start `init` if there is no trusted host unlock identity to enrol. A dev-mode build does not accept this flag.
        #[cfg_attr(not(feature = "dev-mode"), arg(long))]
        #[cfg_attr(feature = "dev-mode", arg(skip))]
        host_unlock: bool,
    },
    /// Make the vault from a migration bundle that `export` wrote on another machine. The service prompts for the export
    /// passphrase, shows a summary, prompts for a new vault passphrase, shows a new recovery key once on the controlling
    /// terminal and, once you confirm you saved it, writes the vault, the source's credentials and approval counters
    /// included. It needs a controlling terminal, and leaves the service Locked. The vault routes nothing until you
    /// approve a config with `config approve`, at a version above every one the source reserved. The BUNDLE must be a
    /// regular file of at most 260 MiB. Before it connects, the command creates `<BUNDLE>.config.toml` beside the bundle with
    /// mode 0600, and refuses a name already taken. After the import it fills that copy from the bundle's config, checked
    /// against the committed config's digest, and prints the `config approve` command for it; if the copy cannot be made it
    /// removes it and prints the digest to check your own copy of the source's config against, and still exits 0. Any
    /// other ending removes the copy. The first approval lists the whole config as added, since nothing is active.
    ///
    /// With --host-unlock, the vault also enrols the identity in the unlock handoff as a recipient, as `init --host-unlock`
    /// does, so a restart unlocks with no owner present. The service refuses to start the import if there is no trusted host
    /// unlock identity to enrol, before any prompt.
    Import {
        /// The bundle file to read.
        bundle: PathBuf,
        /// Also enrol the identity in the unlock handoff as a recipient. A dev-mode build does not accept this flag.
        #[cfg_attr(not(feature = "dev-mode"), arg(long))]
        #[cfg_attr(feature = "dev-mode", arg(skip))]
        host_unlock: bool,
    },
    /// Discard the vault and the config, so `init` can make a new vault: the way out when no passphrase, recovery key or
    /// approver works. It asks for no owner factor, only a confirmation typed at a terminal, which is the vault ID, or the
    /// state directory's path when no vault is Initialized. It refuses a pipe, a file or a missing `/dev/tty` with exit
    /// code 3 before it connects. The service locks first, then removes the store's files and the config, keeps any
    /// foreign file, and ends Locked. Nothing can be recovered afterwards: keep your own copy of the config.
    Reset,
    /// Write the vault as a migration bundle to BUNDLE, for `import` on another machine. The service checks the vault,
    /// prompts for the vault passphrase to authorize the export (switchable to a `tpm` approver's TPM approval PIN), then
    /// for a new export passphrase, typed twice, which seals the bundle; `import` asks for it. The bundle arrives in
    /// `.<BUNDLE name>.partial` beside BUNDLE, created with mode 0600 before anything is sent, and takes BUNDLE's name only
    /// once it is whole. An existing BUNDLE or a leftover partial file is refused before anything is sent. The source vault
    /// keeps serving afterwards.
    Export {
        /// Where to write the bundle; it must not exist.
        bundle: PathBuf,
    },
    /// Issue a fresh caller token: it goes to stdout once, and its token_hash line to stderr. The service keeps no copy;
    /// the token works once a config naming the hash is approved with `config approve`.
    CallerToken,
    /// Enrol a new credential under NAME; the service prompts for the secret, read with echo off or from stdin, so
    /// `pass show fx | iron-vault add fx --origin openexchangerates.org` works. It never overwrites an existing name.
    /// With `--kind oauth-client`, the service first shows the provider definition the record will seal, then prompts for
    /// the client ID (echo on) and the client secret (echo off); the record's origins are the definition's endpoints.
    Add {
        /// The credential name, which routes reference.
        name: String,
        /// The credential's kind: a static key, a Basic username and password, or an OAuth client that login signs
        /// accounts in with.
        #[arg(long, value_enum, default_value_t = AddKindArg::Static)]
        kind: AddKindArg,
        /// A permitted origin: `host`, `host:port`, `[v6]` or `[v6]:port`, without a scheme (HTTPS is implied); the port
        /// defaults to 443. Repeat for each origin, up to 32. Not taken with `--kind oauth-client`.
        #[arg(long = "origin", value_name = "ORIGIN", required_unless_present = "provider", value_parser = OriginParser)]
        origins: Vec<(Host, Port)>,
        /// The OAuth client's provider definition: a shipped name (`google` or `github-app`), or the path of a TOML file
        /// of at most 16 KiB; a value with a `/` or ending in `.toml` is a path. Only with `--kind oauth-client`.
        #[arg(long, value_name = "PROVIDER", required_if_eq("kind", "oauth-client"), value_parser = ProviderParser)]
        provider: Option<ProviderArg>,
    },
    /// Replace NAME's record with a new one, and with it the kind and the origins; the old record need not be readable,
    /// so this also repairs a damaged one. The service shows what changes, asks for the approval passphrase as owner
    /// presence, then prompts for the new secret. On stdin, the first line is the approval passphrase and the rest the
    /// secret. Routes that use NAME keep working only if the new kind and origins suit them; otherwise nothing changes.
    Replace {
        /// The credential name.
        name: String,
        /// The new kind: a static key, or a Basic username and password.
        #[arg(long, value_enum, default_value_t = KindArg::Static)]
        kind: KindArg,
        /// A new permitted origin, as for `add`. Repeat for each origin, up to 32; the old origins are not kept.
        #[arg(long = "origin", value_name = "ORIGIN", required = true, value_parser = OriginParser)]
        origins: Vec<(Host, Port)>,
    },
    /// Remove the credential NAME after you type the approval passphrase. It refuses while a route of the active config
    /// uses the name: approve a config without those routes first.
    Rm {
        /// The credential name to remove.
        name: String,
    },
    /// Sign a provider account in to the OAuth account record NAME by paste-back. The service shows a consent URL to
    /// open in a browser, then asks for the address the browser was sent to, read with echo on; it checks the account
    /// the provider verified against ACCOUNT. NAME is new or holds an OAuth account record, which the login replaces;
    /// another account or client, or an added scope or origin, needs the approval passphrase.
    Login {
        /// The account record's credential name, which routes reference.
        name: String,
        /// The OAuth client record to sign in with.
        #[arg(long)]
        client: String,
        /// A scope to ask for. Repeat for each scope, up to 64; the client's provider definition says whether any is
        /// needed.
        #[arg(long = "scope", value_name = "SCOPE", value_parser = ScopeParser)]
        scopes: Vec<String>,
        /// A permitted origin, as for `add`, matching the provider definition's resource hosts. Repeat for each origin,
        /// up to 32.
        #[arg(long = "origin", value_name = "ORIGIN", required = true, value_parser = OriginParser)]
        origins: Vec<(Host, Port)>,
        /// The account you mean to sign in: Google's email, or GitHub's login.
        #[arg(long)]
        account: String,
    },
    /// Change the approved configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Check the owner's offline recovery key.
    #[command(subcommand)]
    Recovery(RecoveryCommand),
    /// Manage the keys that can open the vault.
    #[command(subcommand)]
    Recipient(RecipientCommand),
    /// Manage the approvers that sign configuration approvals.
    #[command(subcommand)]
    Approver(ApproverCommand),
    /// Check that a retired machine's recipient key is gone from the vault, then print how to decommission the machine. Run it
    /// on the vault that stays, with the key `recipient list` showed for the machine. It exits 1 with `machine-not-forgotten`,
    /// telling you to run `recipient remove`, while the key is still enrolled. It warns when the vault no longer meets the
    /// independence rule or no recovery check has run lately. It changes nothing and runs no TPM tool: you run every step it prints.
    ForgetMachine {
        /// The retired machine's `age1...` recipient key.
        recipient: String,
    },
    /// Print a shell completion script to stdout. It never contacts the service, so it also runs at build time.
    Completions {
        /// The shell to generate the script for.
        #[arg(value_enum)]
        shell: CompletionShell,
    },
}

/// The shells `completions` can generate a script for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// Bash, through the bash-completion framework.
    Bash,
}

/// The credential kinds `add --kind` names: `replace`'s, and an OAuth client, which is enrolled again under a new name
/// rather than replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AddKindArg {
    /// A provider key, sent as is.
    Static,
    /// A username and password, sent as `Authorization: Basic`.
    Basic,
    /// An OAuth client: its ID, its secret and its provider definition.
    OauthClient,
}

impl From<AddKindArg> for CredentialKind {
    fn from(kind: AddKindArg) -> Self {
        match kind {
            AddKindArg::Static => CredentialKind::Static,
            AddKindArg::Basic => CredentialKind::Basic,
            AddKindArg::OauthClient => CredentialKind::OAuthClient,
        }
    }
}

/// The credential kinds `replace --kind` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    /// A provider key, sent as is.
    Static,
    /// A username and password, sent as `Authorization: Basic`.
    Basic,
}

impl From<KindArg> for CredentialKind {
    fn from(kind: KindArg) -> Self {
        match kind {
            KindArg::Static => CredentialKind::Static,
            KindArg::Basic => CredentialKind::Basic,
        }
    }
}

/// Parses `--origin` with the service's own origin rule. Its usage error names the rule and never the value, because
/// diagnostics never echo arguments.
#[derive(Debug, Clone, Copy)]
struct OriginParser;

impl TypedValueParser for OriginParser {
    type Value = (Host, Port);

    fn parse_ref(&self, cmd: &clap::Command, _arg: Option<&clap::Arg>, value: &OsStr) -> Result<Self::Value, clap::Error> {
        let rule = match value.to_str().map(parse_origin) {
            Some(Ok(origin)) => return Ok(origin),
            Some(Err(e)) => e.to_string(),
            None => "an origin must be UTF-8 text".to_owned(),
        };
        Err(cmd.clone().error(ErrorKind::ValueValidation, format!("invalid --origin: {rule}")))
    }
}

/// Parses `--scope`: 1 to [`MAX_SCOPE_LEN`] bytes of text, the bounds the admin protocol carries. The service checks
/// the scope against the provider definition. Its usage error never echoes the value.
#[derive(Debug, Clone, Copy)]
struct ScopeParser;

impl TypedValueParser for ScopeParser {
    type Value = String;

    fn parse_ref(&self, cmd: &clap::Command, _arg: Option<&clap::Arg>, value: &OsStr) -> Result<Self::Value, clap::Error> {
        match value.to_str() {
            Some(scope) if (1..=MAX_SCOPE_LEN).contains(&scope.len()) => Ok(scope.to_owned()),
            _ => Err(cmd.clone().error(
                ErrorKind::ValueValidation,
                format!("invalid --scope: a scope is 1 to {MAX_SCOPE_LEN} bytes of UTF-8 text"),
            )),
        }
    }
}

/// `iron-vault config`'s commands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ConfigCommand {
    /// Propose FILE as the new config: the service shows its summary, asks for confirmation and the approval
    /// passphrase, then commits, publishes and activates it. The summary ends with the verified account (display name,
    /// issuer and subject) each route reaches through an OAuth account, so you see whose account it is before you
    /// sign. Stdin is not read for the config, because it carries the answers to the prompts when it is not a
    /// terminal.
    Approve {
        /// The proposed config file.
        file: PathBuf,
    },
    /// Parse and validate FILE without contacting the service: no running service, vault or root is needed. It prints
    /// `Config ok` and exits 0, or prints why the config is not valid, with the line and column, and exits 1; it exits 2
    /// when FILE cannot be read or is longer than the limit. It does not check what only an approval can: that each
    /// credential exists and permits its route's host, that a peer caller's account exists, or the upstream TLS and log
    /// destination settings. A config that passes can still be refused by `config approve`.
    Check {
        /// The config file to check.
        file: PathBuf,
    },
}

/// `iron-vault recovery`'s commands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum RecoveryCommand {
    /// Prove that your offline recovery key opens this vault: the service prompts for the key, read with echo off or
    /// from stdin, so `pass show iron-vault-recovery | sudo iron-vault recovery check` works. It works while the service
    /// is Locked or Ready, changes nothing but the time it records, and keeps no copy of the key.
    Check,
}

/// `iron-vault approver`'s commands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ApproverCommand {
    /// List every approver, one line each: its approver ID, signer kind, enrolment time, `active` when it signed the active
    /// approval, and label. The first line is the approver a prompt asks first. It works while the service is Ready.
    List,
    /// Enroll another approval signer. The service shows what changes, asks for the approval passphrase of an approver
    /// already pinned, then for the new signer's own approval passphrase, twice; choose one different from the vault
    /// passphrase. The new signer alone can approve a config, so keep its passphrase apart from the first. Prints the new
    /// approver's ID.
    Add {
        /// What the approver is, 1 to 64 bytes: `backup passphrase`.
        #[arg(long)]
        label: String,
        /// The signer kind. `tpm` is offered only on a protected or Compose install with the TPM signing helper, and asks for
        /// a PIN of at least 6 characters; the service refuses the kinds it does not offer.
        #[arg(long, value_enum, default_value_t = SignerKindArg::Software)]
        kind: SignerKindArg,
    },
    /// Remove an approval signer, named by the approver ID `approver list` prints. The service shows what changes, then asks
    /// for the approval passphrase of any pinned approver, the one being removed included. It refuses the last approver and
    /// the approver that signed the active approval: approve the config with another approver first. Copies of the state
    /// directory made before still pin the removed approver. Prints nothing on success.
    Remove {
        /// The approver ID, a UUID.
        #[arg(value_parser = parse_approver_id)]
        approver: [u8; 16],
    },
}

/// Parses an approver ID into the 16 bytes the admin protocol carries. Any UUID passes here: the service decides if it is
/// a version 4 UUID that names a pinned approver.
fn parse_approver_id(text: &str) -> Result<[u8; 16], String> {
    uuid::Uuid::parse_str(text)
        .map(|id| *id.as_bytes())
        .map_err(|_| "not a UUID".to_owned())
}

/// `iron-vault recipient`'s commands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum RecipientCommand {
    /// List every enrolled recipient, one line each: its `age1...` key, role, enrolment time and label. It works while the
    /// service is Ready, and refuses a missing or damaged recipient inventory without changing it.
    List,
    /// Enroll RECIPIENT, an `age1...` public key, as another way to open the vault. This is the alternate migration path:
    /// whoever holds the key can open the vault identity, and with it every credential. The service shows what changes,
    /// then asks for the vault passphrase, which an unlocked vault does not replace; the prompt can switch to a `tpm`
    /// approver's TPM approval PIN. Old copies of `identity.age` are not affected.
    ///
    /// With --recovery, the service instead generates a new offline recovery key and shows it once, as `init` does; save it,
    /// type yes, then authorize with the vault passphrase. Check it with `recovery check`, then remove the old recovery key
    /// with `recipient remove`.
    ///
    /// With --host-unlock, RECIPIENT is a host unlock identity's key, such as a new one provisioned after a lost TPM. It is
    /// enrolled with the `host-unlock` role and authorized the same way. Once a restart reaches Ready with no `unlock`,
    /// remove the old `host-unlock` recipient with `recipient remove`.
    Add {
        /// The `age1...` public key to enroll.
        #[arg(required_unless_present = "recovery", conflicts_with = "recovery")]
        recipient: Option<String>,
        /// Generate a new recovery key and enroll it, instead of enrolling a key you supply.
        #[arg(long)]
        recovery: bool,
        /// Enroll RECIPIENT as the host unlock identity's recipient, role `host-unlock`, rather than `added`.
        #[arg(long, conflicts_with = "recovery")]
        host_unlock: bool,
        /// Which device or copy the key is, 1 to 64 bytes: `alice laptop 2026`.
        #[arg(long)]
        label: String,
    },
    /// Remove an enrolled recipient by its `age1...` key. The service shows what will change, then asks for the approval
    /// passphrase. It refuses the operational recipient, the last recovery recipient and, in the Protected and Container
    /// profiles, the `host-unlock` recipient whose identity the unlock handoff holds. It says that copies of `identity.age` made before
    /// still open with the removed key.
    Remove {
        /// The recipient's `age1...` key, as `recipient list` prints it.
        recipient: String,
    },
}

/// The signer kinds `approver add --kind` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignerKindArg {
    /// A key sealed to its own approval passphrase.
    Software,
    /// A TPM approval key with a PIN.
    Tpm,
    /// A hardware key with PIN and touch.
    Hardware,
}

impl From<SignerKindArg> for RequestedSignerKind {
    fn from(kind: SignerKindArg) -> Self {
        match kind {
            SignerKindArg::Software => RequestedSignerKind::Software,
            SignerKindArg::Tpm => RequestedSignerKind::Tpm,
            SignerKindArg::Hardware => RequestedSignerKind::Hardware,
        }
    }
}

impl Cli {
    /// Parses the process's arguments; a usage error, `--help` or `--version` prints and exits as clap does.
    pub fn parse_args() -> Self {
        Self::try_from_args(std::env::args_os()).unwrap_or_else(|e| e.exit())
    }

    /// Parses `args`, whose first item is the binary's name.
    pub fn try_from_args<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let cli = Self::try_parse_from(args)?;
        // The service binds its deployment's own socket; accepting the flag there would only mislead.
        match (&cli.command, &cli.admin_socket) {
            (Command::Serve { .. }, Some(_)) => Err(Self::command().error(
                ErrorKind::ArgumentConflict,
                "`--admin-socket` is for client commands; `serve` always binds this installation's admin socket",
            )),
            (
                Command::Add {
                    kind, origins, provider, ..
                },
                _,
            ) => checked_add(*kind, origins, provider.as_ref()).map(|()| cli),
            (Command::Replace { origins, .. }, _) if origins.len() > MAX_ORIGINS => Err(too_many_origins("replace")),
            (Command::Login { origins, .. }, _) if origins.len() > MAX_ORIGINS => Err(too_many_origins("login")),
            (Command::Login { scopes, .. }, _) if scopes.len() > MAX_SCOPES => Err(Self::command().error(
                ErrorKind::TooManyValues,
                format!("`login` takes at most {MAX_SCOPES} --scope values"),
            )),
            _ => Ok(cli),
        }
    }
}

/// Checks `add`'s arguments against its kind: an OAuth client takes `--provider` and no `--origin`, and the other kinds
/// the reverse.
fn checked_add(kind: AddKindArg, origins: &[(Host, Port)], provider: Option<&ProviderArg>) -> Result<(), clap::Error> {
    let conflict = |message: &str| Err(Cli::command().error(ErrorKind::ArgumentConflict, message));
    match (kind, origins.is_empty(), provider.is_some()) {
        (AddKindArg::OauthClient, false, _) => {
            conflict("`add --kind oauth-client` takes no --origin: the client record's origins are its provider definition's endpoints")
        }
        (AddKindArg::Static | AddKindArg::Basic, _, true) => conflict("--provider is only for `add --kind oauth-client`"),
        _ if origins.len() > MAX_ORIGINS => Err(too_many_origins("add")),
        _ => Ok(()),
    }
}

/// The error for more `--origin` values than `command` sends.
fn too_many_origins(command: &str) -> clap::Error {
    Cli::command().error(
        ErrorKind::TooManyValues,
        format!("`{command}` takes at most {MAX_ORIGINS} --origin values"),
    )
}

/// `iron-vault ping`: sends `ping` to the admin socket at `socket`, or this installation's, and shows the answer.
#[cfg(target_os = "linux")]
pub fn ping(socket: Option<&Path>) -> ExitCode {
    client::ping(socket).into()
}

/// `iron-vault status`: sends `status` and prints the report; exits 0 only when the service is Ready.
#[cfg(target_os = "linux")]
pub fn status(socket: Option<&Path>) -> ExitCode {
    client::status(socket).into()
}

/// `iron-vault list`: sends `list` and prints one line per credential; exits 4 while no vault is open.
#[cfg(target_os = "linux")]
pub fn list(socket: Option<&Path>) -> ExitCode {
    client::list(socket).into()
}

/// `iron-vault unlock`: sends `unlock` to the admin socket at `socket`, or this installation's, answers the passphrase
/// prompt, and shows the state the service settled in.
#[cfg(target_os = "linux")]
pub fn unlock(socket: Option<&Path>) -> ExitCode {
    client::unlock(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn unlock(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault unlock --recovery`: sends `unlock --recovery`, answers the key and new passphrase prompts from the owner
/// console, and shows the state the service settled in.
#[cfg(target_os = "linux")]
pub fn recovery_unlock(socket: Option<&Path>) -> ExitCode {
    client::recovery_unlock(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recovery_unlock(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault lock`: sends `lock` to the admin socket at `socket`, or this installation's, and shows the new state.
#[cfg(target_os = "linux")]
pub fn lock(socket: Option<&Path>) -> ExitCode {
    client::lock(socket).into()
}

/// `iron-vault reset`: checks that the confirmation can be typed at a terminal, sends `reset`, and prints the result.
#[cfg(target_os = "linux")]
pub fn reset(socket: Option<&Path>) -> ExitCode {
    reset::run_reset(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn reset(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault export`: sends `export`, answers the service's prompts, and keeps the bundle it sends at `bundle`.
#[cfg(target_os = "linux")]
pub fn export(socket: Option<&Path>, bundle: &Path) -> ExitCode {
    export::run_export(socket, bundle).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn export(_socket: Option<&Path>, _bundle: &Path) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault import`: checks for a controlling terminal and a usable bundle file, sends `import` and the bundle, answers
/// the service's prompts, shows the recovery key on the terminal only, and prints the result and the next steps.
#[cfg(target_os = "linux")]
pub fn import(socket: Option<&Path>, bundle: &Path, host_unlock: bool) -> ExitCode {
    import::run_import(socket, bundle, host_unlock).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn import(_socket: Option<&Path>, _bundle: &Path, _host_unlock: bool) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault init`: checks for a controlling terminal, sends `init`, answers the service's prompts, shows the
/// recovery key on the terminal only, and prints the new vault's ID.
#[cfg(target_os = "linux")]
pub fn init(socket: Option<&Path>, host_unlock: bool) -> ExitCode {
    init::run(socket, host_unlock).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn init(_socket: Option<&Path>, _host_unlock: bool) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault caller-token`: sends `caller-token`, writes the token alone to stdout and its `token_hash` line to stderr.
#[cfg(target_os = "linux")]
pub fn caller_token(socket: Option<&Path>) -> ExitCode {
    caller_token::run(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn caller_token(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault add`: sends `add` with the name, kind and origins, answers the service's secret prompts from the owner
/// console, and prints the new record's ID.
#[cfg(target_os = "linux")]
pub fn add(socket: Option<&Path>, name: String, kind: CredentialKind, origins: &[(Host, Port)]) -> ExitCode {
    client::add(socket, name, kind, origins).into()
}

/// `iron-vault add --kind oauth-client`: finds the provider definition, sends it with the name, answers the client ID
/// and client secret prompts from the owner console, and prints the new record's ID.
#[cfg(target_os = "linux")]
pub fn add_oauth_client(socket: Option<&Path>, name: String, provider: &ProviderArg) -> ExitCode {
    client::add_oauth_client(socket, name, provider).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn add_oauth_client(_socket: Option<&Path>, _name: String, _provider: &ProviderArg) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault replace`: sends `replace` with the name, kind and origins, answers the service's prompts from the owner
/// console, and prints the new record's ID.
#[cfg(target_os = "linux")]
pub fn replace(socket: Option<&Path>, name: String, kind: CredentialKind, origins: &[(Host, Port)]) -> ExitCode {
    client::replace(socket, name, kind, origins).into()
}

/// `iron-vault rm`: sends `rm` with the name, answers the approval passphrase prompt from the owner console, and prints
/// `removed NAME`.
#[cfg(target_os = "linux")]
pub fn rm(socket: Option<&Path>, name: String) -> ExitCode {
    client::rm(socket, name).into()
}

/// What `login` sends: the record's name, the client record's name, the scopes, the origins and the account.
#[derive(Debug)]
pub struct LoginArguments {
    /// The account record's credential name.
    pub name: String,
    /// The OAuth client record's credential name.
    pub client: String,
    /// The scopes to ask for.
    pub scopes: Vec<String>,
    /// The parsed permitted origins.
    pub origins: Vec<(Host, Port)>,
    /// The account the owner means to sign in.
    pub account: String,
}

/// `iron-vault login`: sends `login` with its arguments, shows the consent URL and the progress notices, answers the
/// prompts from the owner console, and prints the verified account and the outcome.
#[cfg(target_os = "linux")]
pub fn login(socket: Option<&Path>, arguments: LoginArguments) -> ExitCode {
    client::login(socket, arguments).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn login(_socket: Option<&Path>, _arguments: LoginArguments) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault config approve FILE`: sends FILE's bytes for approval, answers the service's prompts, and shows the
/// committed version.
#[cfg(target_os = "linux")]
pub fn config_approve(socket: Option<&Path>, file: &Path) -> ExitCode {
    client::config_approve(socket, file).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn add(_socket: Option<&Path>, _name: String, _kind: CredentialKind, _origins: &[(Host, Port)]) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn replace(_socket: Option<&Path>, _name: String, _kind: CredentialKind, _origins: &[(Host, Port)]) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault recovery check`: sends `recovery check`, answers the key prompt from the owner console, and prints the
/// vault the key opened and the check time.
#[cfg(target_os = "linux")]
pub fn recovery_check(socket: Option<&Path>) -> ExitCode {
    client::recovery_check(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recovery_check(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault recipient remove`: sends `recipient remove`, answers the approval passphrase prompt from the owner console, and
/// shows the service's notices, which end with what removal does not reach.
#[cfg(target_os = "linux")]
pub fn recipient_remove(socket: Option<&Path>, recipient: String) -> ExitCode {
    client::recipient_remove(socket, recipient).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recipient_remove(_socket: Option<&Path>, _recipient: String) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault forget-machine`: sends the key, prints the checks and the decommission guidance, and exits 1 while the key is
/// still enrolled.
#[cfg(target_os = "linux")]
pub fn forget_machine(socket: Option<&Path>, recipient: String) -> ExitCode {
    forget_machine::run_forget_machine(socket, recipient).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn forget_machine(_socket: Option<&Path>, _recipient: String) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault approver list`: sends `approver list` and prints one line per approver.
#[cfg(target_os = "linux")]
pub fn approver_list(socket: Option<&Path>) -> ExitCode {
    client::approver_list(socket).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn approver_list(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault approver add`: sends `approver add`, answers its prompts from the owner console, and prints the new
/// approver's ID.
#[cfg(target_os = "linux")]
pub fn approver_add(socket: Option<&Path>, kind: RequestedSignerKind, label: String) -> ExitCode {
    client::approver_add(socket, kind, label).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn approver_add(_socket: Option<&Path>, _kind: RequestedSignerKind, _label: String) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault approver remove`: sends `approver remove`, answers the approval passphrase prompt from the owner console, and
/// shows the service's notices.
#[cfg(target_os = "linux")]
pub fn approver_remove(socket: Option<&Path>, approver: [u8; 16]) -> ExitCode {
    client::approver_remove(socket, approver).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn approver_remove(_socket: Option<&Path>, _approver: [u8; 16]) -> ExitCode {
    unsupported_platform()
}

/// `iron-vault recipient list`: sends `recipient list` and prints one line per enrolled recipient.
#[cfg(target_os = "linux")]
pub fn recipient_list(socket: Option<&Path>) -> ExitCode {
    client::recipient_list(socket).into()
}

/// `iron-vault recipient add`: sends `recipient add`, answers the vault passphrase prompt from the owner console, and
/// leaves the completion notice to stderr.
#[cfg(target_os = "linux")]
pub fn recipient_add(socket: Option<&Path>, recipient: String, label: String, host_unlock: bool) -> ExitCode {
    client::recipient_add(socket, recipient, label, host_unlock).into()
}

/// `iron-vault recipient add --recovery`: sends `recipient add` for a new recovery key, shows it on the terminal, and answers
/// the vault passphrase prompt from the owner console.
#[cfg(target_os = "linux")]
pub fn recipient_add_recovery(socket: Option<&Path>, label: String) -> ExitCode {
    recipient_add_recovery::run(socket, label).into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recipient_add_recovery(_socket: Option<&Path>, _label: String) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recipient_add(_socket: Option<&Path>, _recipient: String, _label: String, _host_unlock: bool) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn recipient_list(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn rm(_socket: Option<&Path>, _name: String) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn config_approve(_socket: Option<&Path>, _file: &Path) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn ping(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn lock(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// Says on stderr that client commands do not run on this platform, and exits 3.
#[cfg(not(target_os = "linux"))]
fn unsupported_platform() -> ExitCode {
    eprintln!("iron-vault: client commands are not supported on this platform yet");
    Exit::Unreachable.into()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn list(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

/// The client is Linux-only for now, like the service.
#[cfg(not(target_os = "linux"))]
pub fn status(_socket: Option<&Path>) -> ExitCode {
    unsupported_platform()
}

#[cfg(test)]
mod tests;
