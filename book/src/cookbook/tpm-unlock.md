# Unlock at boot with a TPM

*Not run: this recipe needs root and a TPM 2.0 on Ubuntu 26.04 (or 24.04), and none was available when it was checked, so no
output is shown. Every command comes from the [TPM unlock section](../installation/linux-install.md#tpm-unlock) of the
Linux install guide.*

Make a protected Linux install reach Ready after a reboot with no `iron-vault unlock`, from a key that `systemd-creds`
seals to the machine's TPM. It replaces neither the vault passphrase nor the recovery key.

TPM unlock's release check was recorded as met on 2026-11-27, using a TPM emulator ([script
run](../../../design/evidence/tpm-unlock-check-2026-11-26.md), then [lockout recovery and power
loss](../../../design/evidence/tpm-unlock-check-2026-11-27-swtpm.md)) and [one Ubuntu 26.04.1 machine with an AMD
firmware TPM](../../../design/evidence/tpm-unlock-check-2026-11-27.md); the TPM lockout checks have only emulator
evidence. No release check run covered the `--portable` warning about a crypttab keyscript that isn't known to ask a
person, or the provisioning helper stopping on a release neither supported nor allowed, and the `--portable` `yes`
prompt was checked only with an unencrypted root. The emulator's script run had six failures, all caused by the script;
on the machine, the check for age secret keys failed in the script because of files left by earlier checks, then passed
by hand.

**The package itself has not had a release check on a real machine yet, so don't rely on it to protect real secrets.**

Before you start:

- **There is no TPM PIN.** Anyone who can boot the machine into a trusted image can start the vault. On a laptop, use
  `--portable` with a disk encrypted under a pre-boot secret.
- **A Secure Boot update ends it.** If the update changes PCR 7, the next boot's unseal fails and the service goes to
  Locked. Unlock with the passphrase, then provision again (see
  [before a Secure Boot key or firmware update](../installation/linux-install.md#before-a-secure-boot-key-or-firmware-update)).
- **Ubuntu 26.04 LTS; also runs on 24.04.** On 24.04 the provisioning helper notes that no release check runs there.
  Elsewhere the helper stops and changes nothing. A host unlock set up earlier may still open the vault when the
  service starts. If the service is Locked, run `unlock`, or `unlock --recovery` with the recovery key.

## Prerequisites

- Ubuntu 26.04 LTS (or 24.04) with Secure Boot on and a TPM 2.0, and the package installed as in the
  [install guide](../installation/linux-install.md#install).
- `age-keygen` (Ubuntu package `age`).
- Encrypted swap and hibernation storage ([guide](../installation/linux-install.md#encrypt-swap-and-hibernation-storage)).
- The vault passphrase, the approval passphrase and a place to keep the recovery key offline.

## Steps

1. Seal an identity to the TPM. Use `--server` for a server, or `--portable` for a laptop whose disk is encrypted with a
   pre-boot secret. Type `yes` when it asks:

   ```sh
   sudo iron-vault-provision-host-unlock --server
   ```

   It prints a recipient key, `age1…`, and writes `/etc/iron-vault-host/host-unlock.cred`. Note the key.

2. Start the handoff unit:

   ```sh
   sudo systemctl start iron-vault-host-unlock.service
   ```

3. Enrol the identity. For a new vault, `init` does it, and shows the recovery key once: store it offline.

   ```sh
   sudo iron-vault init --host-unlock
   sudo iron-vault unlock
   ```

   For an existing vault, enrol the key from step 1 instead, with the vault passphrase:

   ```sh
   sudo iron-vault recipient add --host-unlock age1… --label "host unlock"
   ```

4. Prove the recovery key still opens the vault:

   ```sh
   sudo iron-vault recovery check
   ```

5. Reboot, and look at the service without typing anything:

   ```sh
   sudo reboot
   # after the machine is back
   sudo iron-vault status
   ```

The recipe ends when `status` shows the service Ready and the host unlock outcome `unlocked`, with no `unlock` since the
reboot:

```text
service: ready
…
host unlock: unlocked
```

## What can go wrong

- **`host unlock: unseal_failed`.** The handoff unit failed, so there was no handoff. Its journal
  (`journalctl -b -u iron-vault-host-unlock.service`) usually says why:
    - The TPM would not unseal the key, as after a Secure Boot or firmware update: open the vault with
      `sudo iron-vault unlock`, or with `sudo iron-vault unlock --recovery` if you forgot the vault passphrase. Then
      follow [After the update](../installation/linux-install.md#after-the-update).
    - `ErrorCode (0x00000921)` and `No locks available`: the TPM is in lockout. Don't provision again, see
      [A TPM in lockout](../installation/linux-install.md#other-things-to-know).
    - Anything else, such as a failed mount: fix it, then restart the service, which starts the failed unit again.
- **`host unlock: absent`.** The service found neither a handoff nor the unseal-failure file. For example, there is no
  blob, or the handoff unit did not run or was stopped. Check `systemctl status iron-vault-host-unlock.service` and that
  `/etc/iron-vault-host/host-unlock.cred` exists.
- **`host unlock: refused`.** The host unlock did not open the vault. The `vault.host-unlock` record in the
  [audit log](../reference/audit-log.md#service-and-lock-state) has the `refusal`, and
  [files and locations](../reference/files.md#host-unlock-handoff) says what each one means. Fix the cause and restart
  the service. Before that, you can try `sudo iron-vault unlock`, except after `memory_unprotected` or
  `not_initialized`, when it would be refused. `untrusted` can also mean the handoff changed while
  the service was opening it, as when the handoff unit is restarted by hand while the service starts. If so, let the
  unit finish before you restart the service.
- **`host unlock: owner_locked`.** An earlier `lock`, or a `reset` that stopped early, left the owner-lock file, or the
  service couldn't check for it. A passphrase `unlock` or `unlock --recovery` removes the file
  ([lock, unlock and restart](lock-unlock-restart.md#a-lock-survives-a-restart)). If `status` shows `reset unfinished`,
  both are refused: [run `reset` again](reset-vault.md#what-can-go-wrong).
- **The helper fails with an error from `systemd-creds`.** Another operating system may have set the TPM's owner password.

## Reference

- [TPM unlock in the install guide](../installation/linux-install.md#tpm-unlock), including
  [retiring it](../installation/linux-install.md#retire-tpm-unlock)
- [Files and locations](../reference/files.md#host-unlock-handoff)
- [Design](../../../design/tpm-unlock.md) and
  [§14](../../../design/iron-vault-specification.md#14-recipients-startup-and-memory) of the specification.
