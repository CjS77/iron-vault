// SPDX-License-Identifier: MPL-2.0
//! The signal watcher. Once the owner console is open, in either mode, SIGINT, SIGQUIT, SIGTERM and SIGHUP end the
//! command through it, so it can restore the terminal and tell the owner what to do with a recovery key already shown.

use std::io::{self, Write};
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use tokio::signal::unix::{SignalKind, signal};

use super::{InputError, lock_signal_advice, tty};

/// Where the system logger listens.
const SYSLOG_SOCKET: &str = "/dev/log";

/// Starts a thread that ends the command on SIGINT, SIGQUIT, SIGTERM or SIGHUP. Called once, when the console opens.
///
/// The handlers are registered here, before any prompt is read or any key is shown, so none of these signals finds its
/// default action, which would kill the process with echo still off or without the owner's advice.
pub(super) fn watch() -> Result<(), InputError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(InputError::Signals)?;
    let (mut interrupt, mut quit, mut terminate, mut hangup) = {
        let _context = runtime.enter();
        let watch = |kind| signal(kind).map_err(InputError::Signals);
        (
            watch(SignalKind::interrupt())?,
            watch(SignalKind::quit())?,
            watch(SignalKind::terminate())?,
            watch(SignalKind::hangup())?,
        )
    };
    std::thread::Builder::new()
        .name("console-signals".to_owned())
        .spawn(move || {
            let received = runtime.block_on(async {
                tokio::select! {
                    _ = interrupt.recv() => SignalKind::interrupt(),
                    _ = quit.recv() => SignalKind::quit(),
                    _ = terminate.recv() => SignalKind::terminate(),
                    _ = hangup.recv() => SignalKind::hangup(),
                }
            });
            end(received)
        })
        .map(drop)
        .map_err(InputError::Signals)
}

/// Restores the terminal if echo is off, gives the owner any advice the command set, and exits with the status a shell
/// reports for a process `received` killed: 128 plus the signal number, 130 for SIGINT.
fn end(received: SignalKind) -> ! {
    end_with(|advice| {
        if let Some(advice) = advice {
            // A hangup means the terminal has gone, and stderr may have gone with it. The logger goes first: a stderr
            // pipe whose reader has stalled would block the write, and the log line would never be sent.
            if received == SignalKind::hangup() {
                log_advice(Path::new(SYSLOG_SOCKET), advice);
            }
            let _ = writeln!(io::stderr(), "iron-vault: {advice}");
        }
        std::process::exit(128 + received.as_raw_value())
    })
}

/// Restores the terminal if echo is off, then runs `exit`, which ends the process, with any advice the command set.
///
/// The advice stays locked until then, even when there is none, however long a stalled stderr or logger delays the exit.
/// So the command's other thread cannot record the owner's confirming answer, and cannot send it, once this has chosen
/// advice that the answer would make wrong.
fn end_with<T>(exit: impl FnOnce(Option<&str>) -> T) -> T {
    tty::restore_then(|| {
        let advice = lock_signal_advice();
        exit(advice.as_deref())
    })
}

/// Sends `advice` to the system logger listening at `socket`. Best effort: without a logger only this copy is lost. The
/// advice is the command's fixed text and names no secret.
fn log_advice(socket: &Path, advice: &str) {
    let _ = UnixDatagram::unbound().and_then(|logger| logger.send_to(syslog_line(advice).as_bytes(), socket));
}

/// One syslog line at facility user and severity warning (`<12>`), tagged with the command and its pid. The logger adds
/// the time and the host.
fn syslog_line(advice: &str) -> String {
    format!("<12>iron-vault[{}]: {advice}", std::process::id())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::net::UnixDatagram;
    use std::sync::{TryLockError, mpsc};
    use std::thread;

    use iron_vault::admin::protocol::{OwnerInput, Prompt, RevealedSecret};
    use iron_vault::admin::{DEAD_RECOVERY_KEY, UNCONFIRMED_IMPORT_KEY, UNCONFIRMED_RECOVERY_KEY, UNCONFIRMED_ROTATED_KEY};
    use zeroize::Zeroizing;

    use super::super::{OwnerConsole, SIGNAL_ADVICE, hold_signal_advice};
    use super::*;
    use crate::cli::init::RecoveryKeyWatch;

    /// An owner console that answers each prompt with `yes`, after running its hook, and shows nothing.
    struct Confirming(Box<dyn FnMut() + Send>);

    impl OwnerConsole for Confirming {
        fn collect(&mut self, _prompt: &Prompt) -> Result<OwnerInput, InputError> {
            (self.0)();
            Ok(OwnerInput::new(Zeroizing::new(b"yes".to_vec())))
        }

        fn notice(&mut self, _text: &str) -> Result<(), InputError> {
            Ok(())
        }

        fn reveal(&mut self, _secret: &RevealedSecret) -> Result<(), InputError> {
            Ok(())
        }
    }

    type Watch = fn(Confirming) -> RecoveryKeyWatch<Confirming>;

    /// The watch of `init`, `import` and `recipient add --recovery`, whether the prompt that confirms is secret, and the
    /// advice after it.
    const COMMANDS: [(Watch, bool, &str); 3] = [
        (RecoveryKeyWatch::new, false, UNCONFIRMED_RECOVERY_KEY),
        (RecoveryKeyWatch::import, false, UNCONFIRMED_IMPORT_KEY),
        (RecoveryKeyWatch::rotation, true, UNCONFIRMED_ROTATED_KEY),
    ];

    /// A watch that has shown a key and runs `before_answer` as it collects each answer.
    fn shown(watch: Watch, before_answer: impl FnMut() + Send + 'static) -> RecoveryKeyWatch<Confirming> {
        let mut watch = watch(Confirming(Box::new(before_answer)));
        watch
            .reveal(&RevealedSecret::new(Zeroizing::new(b"AGE-SECRET-KEY-1".to_vec())))
            .unwrap();
        watch
    }

    fn prompt(secret: bool) -> Prompt {
        Prompt {
            label: "Confirm".to_owned(),
            secret,
            switchable: false,
        }
    }

    /// Whether the advice is locked, so setting it would wait.
    fn advice_is_locked() -> bool {
        matches!(SIGNAL_ADVICE.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// Runs the exit path while another thread collects the confirming answer, once the advice is chosen. Returns the
    /// advice, and whether the answer was returned before the exit and after it.
    ///
    /// The other thread tests the lock where it is about to record the answer. If the lock is free, the exit path waits
    /// for the answer, which nothing then holds back; if it is held, the answer cannot have been returned. Neither case
    /// depends on timing. Every wait ends if the other thread fails.
    fn answer_after_advice(watch: Watch, secret: bool) -> (String, bool, bool) {
        let (advice_chosen, wait_for_advice) = mpsc::channel();
        let (report_lock, locked) = mpsc::channel();
        let (return_answer, returned) = mpsc::channel();
        let mut watch = shown(watch, move || {
            let _ = wait_for_advice.recv();
            let _ = report_lock.send(advice_is_locked());
        });
        let command = thread::spawn(move || {
            let _ = return_answer.send(watch.answer(&prompt(secret)).map(drop));
        });

        let (advice, before_exit) = end_with(|advice| {
            let _ = advice_chosen.send(());
            let before_exit = match locked.recv() {
                Ok(true) => returned.try_recv().is_ok(),
                _ => returned.recv().is_ok(),
            };
            (advice.map(str::to_owned), before_exit)
        });
        let after_exit = returned.recv().is_ok();
        command.join().unwrap();
        (advice.unwrap(), before_exit, after_exit)
    }

    #[test]
    fn no_confirming_answer_is_returned_to_be_sent_once_the_discard_advice_is_chosen() {
        let _advice = hold_signal_advice();
        let outcomes = COMMANDS.map(|(watch, secret, _)| answer_after_advice(watch, secret));

        assert!(
            outcomes.iter().all(|(advice, ..)| advice.ends_with(DEAD_RECOVERY_KEY)),
            "{outcomes:?}"
        );
        let returned = outcomes.map(|(_, before_exit, after_exit)| (before_exit, after_exit));
        assert_eq!(returned, [(false, true); 3], "(before the exit, after it) for each command");
    }

    #[test]
    fn a_confirming_answer_recorded_first_gets_the_keep_advice() {
        let _advice = hold_signal_advice();
        COMMANDS.into_iter().for_each(|(watch, secret, keep)| {
            shown(watch, || {}).answer(&prompt(secret)).unwrap();
            let advice = end_with(|advice| advice.map(str::to_owned)).unwrap();
            assert!(advice.ends_with(keep), "{advice}");
        });
    }

    /// A signal can arrive after a key is shown but before its advice is set. The command must then not go on to its
    /// confirming prompt.
    #[test]
    fn the_advice_stays_locked_until_the_exit_when_there_is_none() {
        let _advice = hold_signal_advice();
        assert_eq!(end_with(|advice| (advice.map(str::to_owned), advice_is_locked())), (None, true));
    }

    #[test]
    fn the_advice_reaches_the_logger_as_one_warning_line() {
        let dir = std::env::temp_dir().join(format!("iv-syslog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let socket = dir.join("log");
        let logger = UnixDatagram::bind(&socket).unwrap();

        log_advice(&socket, "keep the recovery key");

        let mut line = [0; 256];
        let len = logger.recv(&mut line).unwrap();
        let expected = format!("<12>iron-vault[{}]: keep the recovery key", std::process::id());
        assert_eq!(line.get(..len), Some(expected.as_bytes()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_logger_is_ignored() {
        log_advice(Path::new("/nonexistent/iron-vault/log"), "keep the recovery key");
    }
}
