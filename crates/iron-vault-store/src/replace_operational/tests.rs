// SPDX-License-Identifier: MPL-2.0
use std::collections::BTreeMap;
use std::io;

use secrecy::{ExposeSecret, SecretString};

use super::*;
use crate::fault_fs::FsCall;
use crate::secret_types_tests::assert_hides;
use crate::test_vault::TestVault;
use crate::{
    ApproverId, Passphrase, RecipientChangeRefusal, RecipientRole, StateFileName, open_passphrase_envelope, read_identity_envelope,
    seal_passphrase_envelope_for_tests, unwrap_identity,
};

/// The files a recovery unlock's write steps may change; every other file stays byte-identical.
const CHANGED: [&str; 3] = ["identity.age", "operational.age", "recipients.age"];

fn passphrase(text: &str) -> Passphrase {
    Passphrase::new(SecretString::from(text)).unwrap()
}

/// A new operational identity with its passphrase envelope, as step 1 of a recovery unlock makes them.
struct Candidate {
    identity: RecipientIdentity,
    envelope: Vec<u8>,
    passphrase: Passphrase,
}

impl Candidate {
    fn new(text: &str) -> Self {
        let (identity, passphrase) = (RecipientIdentity::generate(), passphrase(text));
        let envelope = seal_passphrase_envelope_for_tests(&identity, &passphrase).unwrap();
        Self {
            identity,
            envelope,
            passphrase,
        }
    }
}

/// Returns a vault as `init` leaves it, with `operational.age` sealed to the forgotten passphrase, and stand-ins for the
/// approval state and an approver key envelope, which a recovery unlock must never touch.
fn vault(label: &str) -> (TestVault, Passphrase) {
    let vault = TestVault::new(label);
    let old = passphrase("the forgotten passphrase");
    vault.put(
        &StateFileName::passphrase_envelope(),
        &seal_passphrase_envelope_for_tests(&vault.operational, &old).unwrap(),
    );
    vault.put(&StateFileName::approval_state(), b"approval state stand-in");
    vault.put(&StateFileName::approver_key(ApproverId::generate()), b"approver key stand-in");
    (vault, old)
}

fn replace(vault: &TestVault, inventory: &RecipientInventory, new: &Candidate) -> Result<usize, ReplaceOperationalError> {
    let new = NewOperational {
        identity: &new.identity,
        envelope: &new.envelope,
        enrolled_at: UtcSecond::EPOCH,
    };
    replace_operational_identity(&vault.lock, &vault.fs, &vault.vault, inventory, &vault.recovery, &new)
}

/// Returns `true` if and only if `identity` unwraps `identity.age` on disk to the vault identity.
fn opens(vault: &TestVault, identity: &RecipientIdentity) -> bool {
    let envelope = read_identity_envelope(&vault.lock, &vault.fs).unwrap();
    unwrap_identity(&envelope, identity).is_ok_and(|unwrapped| unwrapped.public_key() == vault.vault.public_key())
}

/// Returns `true` if and only if `passphrase` opens `operational.age` on disk and its identity opens `identity.age`.
fn passphrase_opens(vault: &TestVault, passphrase: &Passphrase) -> bool {
    let envelope = read_passphrase_envelope(&vault.lock, &vault.fs).unwrap();
    open_passphrase_envelope(&envelope, passphrase).is_ok_and(|operational| opens(vault, &operational))
}

fn operational_keys(inventory: &RecipientInventory) -> Vec<RecipientKey> {
    inventory
        .entries()
        .filter(|entry| entry.role() == RecipientRole::Operational)
        .map(|entry| entry.key().clone())
        .collect()
}

/// Returns every file the write steps must leave as it was.
fn untouched(vault: &TestVault) -> BTreeMap<String, Vec<u8>> {
    vault
        .files()
        .into_iter()
        .filter(|(name, _)| !CHANGED.contains(&name.as_str()))
        .collect()
}

/// Counts the filesystem calls a clean run makes.
fn clean_calls() -> usize {
    let (vault, _) = vault("replace-count");
    let from = vault.calls();
    replace(&vault, &vault.inventory, &Candidate::new("a new vault passphrase")).unwrap();
    vault.calls() - from
}

/// Checks the ways in that `outcome` promises: the recovery key always, and the old, either or new passphrase.
fn assert_ways_in(vault: &TestVault, outcome: &Result<usize, ReplaceOperationalError>, old: &Passphrase, new: &Passphrase, at: &str) {
    assert!(opens(vault, &vault.recovery), "{at}");
    let (old_opens, new_opens) = (passphrase_opens(vault, old), passphrase_opens(vault, new));
    let in_force = outcome
        .as_ref()
        .map_or_else(|e| e.vault_passphrase(), |_| VaultPassphraseInForce::New);
    match in_force {
        VaultPassphraseInForce::Old => assert!(old_opens && !new_opens, "{at}"),
        VaultPassphraseInForce::Either => assert!(old_opens != new_opens, "{at}"),
        VaultPassphraseInForce::New => assert!(new_opens && !old_opens, "{at}"),
    }
}

/// Runs again from whatever a failure left, after the inventory check, and checks it converges: exactly one
/// `operational` recipient, the new one, which the new passphrase reaches.
fn assert_rerun_converges(vault: &TestVault, untouched_before: &BTreeMap<String, Vec<u8>>, at: &str) {
    let inventory = vault.check().unwrap().inventory;
    let before = operational_keys(&inventory).len();
    let again = Candidate::new("the passphrase of the second run");
    assert_eq!(replace(vault, &inventory, &again), Ok(before), "{at}");
    let checked = vault.check().unwrap();
    assert_eq!(checked.recovered, None, "{at}");
    assert_eq!(operational_keys(&checked.inventory), [again.identity.recipient_key()], "{at}");
    assert!(passphrase_opens(vault, &again.passphrase) && opens(vault, &vault.recovery), "{at}");
    assert_eq!(untouched(vault), *untouched_before, "{at}");
}

#[test]
fn the_new_passphrase_replaces_the_forgotten_one() {
    let (vault, old) = vault("replace-clean");
    let before = untouched(&vault);
    let new = Candidate::new("a new vault passphrase");
    assert_eq!(replace(&vault, &vault.inventory, &new), Ok(1));
    assert!(passphrase_opens(&vault, &new.passphrase) && !passphrase_opens(&vault, &old));
    assert!(opens(&vault, &vault.recovery) && !opens(&vault, &vault.operational));
    let checked = vault.check().unwrap();
    assert_eq!(checked.recovered, None);
    assert_eq!(operational_keys(&checked.inventory), [new.identity.recipient_key()]);
    let recovery = checked.inventory.get(&vault.recovery.recipient_key()).unwrap();
    assert_eq!(recovery, vault.inventory.get(&vault.recovery.recipient_key()).unwrap());
    assert_eq!(checked.inventory.entries().len(), 2);
    assert_eq!(vault.file(&StateFileName::staged_recipient_inventory()), None);
    assert_eq!(untouched(&vault), before);
    assert!(before.contains_key("manifest.age") && before.contains_key("approval.age"));
    assert!(before.keys().any(|name| name.starts_with("record-")) && before.keys().any(|name| name.starts_with("approver-")));
}

#[test]
fn the_steps_run_in_the_designed_order() {
    let (vault, _) = vault("replace-order");
    let from = vault.calls();
    replace(&vault, &vault.inventory, &Candidate::new("a new vault passphrase")).unwrap();
    let renamed: Vec<String> = vault.fs.trace()[from..]
        .iter()
        .filter_map(|call| match call {
            FsCall::Rename { to, .. } => Some(to.file_name().unwrap().to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let change = ["recipients.age.staged", "identity.age", "recipients.age"];
    let expected: Vec<&str> = change.iter().chain(&["operational.age"]).chain(&change).copied().collect();
    assert_eq!(renamed, expected);
}

#[test]
fn a_fault_at_any_call_leaves_the_ways_in_the_error_names_and_a_rerun_converges() {
    (0..clean_calls()).for_each(|k| {
        let (vault, old) = vault("replace-fault");
        let before = untouched(&vault);
        let new = Candidate::new("a new vault passphrase");
        vault.fs.fail_call(vault.calls() + k, io::ErrorKind::Other);
        let outcome = replace(&vault, &vault.inventory, &new);
        let at = format!("call {k}: {outcome:?}");
        assert_ways_in(&vault, &outcome, &old, &new.passphrase, &at);
        vault.fs.crash();
        assert_ways_in(&vault, &outcome, &old, &new.passphrase, &at);
        assert_rerun_converges(&vault, &before, &at);
    });
}

#[test]
fn power_loss_at_any_call_leaves_a_way_in_and_a_rerun_converges() {
    (0..=clean_calls()).for_each(|k| {
        let (vault, old) = vault("replace-power");
        let before = untouched(&vault);
        let new = Candidate::new("a new vault passphrase");
        vault.fs.cut_power_after(vault.calls() + k);
        let outcome = replace(&vault, &vault.inventory, &new);
        vault.fs.crash();
        let at = format!("call {k}: {outcome:?}");
        assert_ways_in(&vault, &outcome, &old, &new.passphrase, &at);
        assert_rerun_converges(&vault, &before, &at);
    });
}

/// Fails the first call of a run that matches `is_target`, as a clean run makes them, and returns the outcome.
fn fail_first_match(vault: &TestVault, is_target: impl Fn(&FsCall) -> bool) -> Result<usize, ReplaceOperationalError> {
    let (probe, _) = self::vault("replace-probe");
    let from = probe.calls();
    replace(&probe, &probe.inventory, &Candidate::new("a probe passphrase")).unwrap();
    let k = probe.fs.trace()[from..].iter().position(is_target).unwrap();
    vault.fs.fail_call(vault.calls() + k, io::ErrorKind::Other);
    replace(vault, &vault.inventory, &Candidate::new("a new vault passphrase"))
}

fn names(call: &FsCall, op: crate::fault_fs::FsOp, file: &str) -> bool {
    let path = match call {
        FsCall::Rename { to, .. } => to,
        FsCall::CreatePrivate(path) | FsCall::ReadBounded(path) | FsCall::RemoveFile(path) => path,
        _ => return false,
    };
    call.op() == op && path.file_name().is_some_and(|name| name == file)
}

#[test]
fn an_enroll_left_unfinished_stops_before_the_passphrase_step() {
    let (vault, old) = vault("replace-enroll-unfinished");
    let envelope = vault.file(&StateFileName::passphrase_envelope());
    let outcome = fail_first_match(&vault, |call| {
        names(call, crate::fault_fs::FsOp::RemoveFile, "recipients.age.staged")
    });
    let error = outcome.unwrap_err();
    assert_eq!(error.step(), ReplaceOperationalStep::Enroll);
    assert!(matches!(error.fault(), ReplaceOperationalFault::Unfinished(_)));
    assert_eq!(
        (error.committed(), error.vault_passphrase()),
        (Some(ChangeCommitted::Yes), VaultPassphraseInForce::Old)
    );
    assert_eq!(vault.file(&StateFileName::passphrase_envelope()), envelope);
    assert!(passphrase_opens(&vault, &old));
}

#[test]
fn a_passphrase_write_whose_directory_fsync_failed_keeps_the_old_recipient() {
    let (vault, old) = vault("replace-passphrase-fsync");
    let (probe, _) = self::vault("replace-fsync-probe");
    let from = probe.calls();
    replace(&probe, &probe.inventory, &Candidate::new("a probe passphrase")).unwrap();
    let trace = &probe.fs.trace()[from..];
    let rename = trace
        .iter()
        .position(|call| names(call, crate::fault_fs::FsOp::Rename, "operational.age"))
        .unwrap();
    assert!(matches!(trace[rename + 1], FsCall::SyncDir(_)));
    vault.fs.fail_call(vault.calls() + rename + 1, io::ErrorKind::Other);
    let error = replace(&vault, &vault.inventory, &Candidate::new("a new vault passphrase")).unwrap_err();
    assert_eq!(error.step(), ReplaceOperationalStep::Passphrase);
    assert_eq!(
        (error.committed(), error.vault_passphrase()),
        (None, VaultPassphraseInForce::Either)
    );
    assert!(opens(&vault, &vault.operational));
    assert_eq!(operational_keys(&vault.check().unwrap().inventory).len(), 2);
    vault.fs.crash();
    assert!(passphrase_opens(&vault, &old));
}

/// A read back that differs leaves `operational.age` unknown, so either passphrase may open the vault and the old
/// recipient is kept; a failed read back runs in the fault sweep above.
#[test]
fn a_mismatched_read_back_is_either_passphrase() {
    let mismatch = at(ReplaceOperationalStep::Passphrase)(ReplaceOperationalFault::EnvelopeMismatch);
    assert_eq!(
        (mismatch.committed(), mismatch.vault_passphrase()),
        (None, VaultPassphraseInForce::Either)
    );
}

#[test]
fn a_retire_left_unfinished_still_succeeds() {
    let (vault, _) = vault("replace-retire-unfinished");
    let (probe, _) = self::vault("replace-retire-probe");
    let from = probe.calls();
    replace(&probe, &probe.inventory, &Candidate::new("a probe passphrase")).unwrap();
    let cleanup = probe.fs.trace()[from..]
        .iter()
        .rposition(|call| names(call, crate::fault_fs::FsOp::RemoveFile, "recipients.age.staged"))
        .unwrap();
    vault.fs.fail_call(vault.calls() + cleanup, io::ErrorKind::Other);
    let new = Candidate::new("a new vault passphrase");
    assert_eq!(replace(&vault, &vault.inventory, &new), Ok(1));
    assert_eq!(vault.check().unwrap().recovered, Some(crate::ChangeRecovery::Completed));
    assert!(passphrase_opens(&vault, &new.passphrase) && !opens(&vault, &vault.operational));
}

#[test]
fn a_refused_enroll_writes_nothing() {
    let (vault, _) = vault("replace-refused");
    let (before, calls) = (vault.files(), vault.calls());
    let reused = Candidate {
        identity: RecipientIdentity::from_secret_text(vault.recovery.secret_text().expose_secret().as_bytes()).unwrap(),
        ..Candidate::new("a new vault passphrase")
    };
    let error = replace(&vault, &vault.inventory, &reused).unwrap_err();
    assert_eq!(
        error.fault(),
        &ReplaceOperationalFault::Change(RecipientChangeError::Refused(RecipientChangeRefusal::AlreadyEnrolled))
    );
    assert_eq!(
        (error.committed(), error.vault_passphrase()),
        (Some(ChangeCommitted::No), VaultPassphraseInForce::Old)
    );
    assert_eq!(vault.calls(), calls);
    assert_eq!(vault.files(), before);
}

#[test]
fn the_labels_are_the_audit_logs() {
    let steps = [
        ReplaceOperationalStep::Enroll,
        ReplaceOperationalStep::Passphrase,
        ReplaceOperationalStep::Retire,
    ];
    assert_eq!(steps.map(ReplaceOperationalStep::label), ["enroll", "passphrase", "retire"]);
    let in_force = [
        VaultPassphraseInForce::Old,
        VaultPassphraseInForce::Either,
        VaultPassphraseInForce::New,
    ];
    assert_eq!(in_force.map(VaultPassphraseInForce::label), ["old", "either", "new"]);
}

#[test]
fn nothing_the_replacement_returns_shows_a_secret() {
    let (vault, _) = vault("replace-secrets");
    let new = Candidate::new("a new vault passphrase");
    vault.fs.fail_first(crate::fault_fs::FsOp::SyncFile, io::ErrorKind::Other);
    let failed = replace(&vault, &vault.inventory, &new);
    assert!(failed.is_err());
    let secrets = [
        vault.vault.secret_text().expose_secret().to_owned(),
        vault.recovery.secret_text().expose_secret().to_owned(),
        new.identity.secret_text().expose_secret().to_owned(),
        "a new vault passphrase".to_owned(),
    ];
    secrets.iter().for_each(|secret| {
        assert_hides(&failed, secret);
        assert!(!failed.as_ref().unwrap_err().to_string().contains(secret.as_str()));
    });
}
