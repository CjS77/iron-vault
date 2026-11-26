# TPM approval signer check, 2026-11-26

Two runs of [`tpm-signer-check.sh`](../../scripts/release/tpm-signer-check.sh) with the package installed (K-335).
Together they complete the signer's [release check](../tpm-approval-signer.md#release-checks): every item passed in a
run where it counts as evidence.

- **On a machine's firmware TPM** (from "Host" to "The dictionary-attack settings"): the non-destructive items and
  three unclean power cuts. 15 items passed, none failed, and items 7 and 10 were skipped. Those two change the TPM's
  dictionary-attack parameters or clear it, so they never run on hardware.
- **In a VM whose TPM is `swtpm`**, with `--emulated-tpm`, hosted on the same machine
  ([below](#the-emulated-tpm-run)): every item except power loss. 11 items passed, none failed, and item 12 (power loss)
  was skipped as hardware-only. This run is the evidence for items 7 and 10.

## Host

| | |
|---|---|
| Script | `ff72f62c` (fix(release): answer the TPM signer check's prompts only when one is waiting) |
| Package | `iron-vault` 0.7.0-alpha (the audit log's `service_version`) |
| Machine | Geekom A5 Pro (AMD Ryzen), the machine of the [Compose host unlock run](compose-unlock-check-2026-11-26.md) |
| OS | Ubuntu 26.04 LTS; the kernel and systemd versions were not recorded |
| TPM | AMD firmware TPM (fTPM), as recorded in the Compose run: `TPM2_PT_MANUFACTURER` 0x414D4400 (`AMD`), `TPM2_PT_FIRMWARE_VERSION_1` 0x30057, `TPM2_PT_FIRMWARE_VERSION_2` 0x5 |

Parts 2, 3 and 4 each followed a hard power cut, with no clean shutdown.

## Attempts before this run

Two earlier attempts on the same machine stopped because of the script, not the package. Each was cleaned up with
`--cleanup` and `iron-vault reset` before the next.

- **Item 4** called `unlock` straight after `systemctl restart`. The unit is `Type=exec`, so the restart returns before
  the service has bound the admin socket, and `unlock` found no socket. `b718d0e2` waits for `iron-vault ping` after a
  restart and after each boot.
- **Item 5 hung** in `replace`. The script's pty driver typed each answer after 0.8 s of quiet output. The fTPM took
  longer than that to sign with the PIN, so the driver typed the new value before its prompt. The CLI discards input
  typed before a secret prompt, so `replace` waited until the service cancelled the command after 5 minutes. The
  emulated TPM in earlier runs signs fast enough to hide this. `ff72f62c` answers only once a prompt is waiting, and
  kills a command still running after 180 s.

## Part 1

```
PASS item 1: the service has no TPM device and links no libtss2
PASS item 2: the helper's account, group and socket
PASS item 3: approver add --kind tpm enrolls, with a 0600 blob
PASS item 4: config approve with the PIN is a 191-byte envelope that survives a restart
PASS item 5: replace, rm and recipient remove accept the PIN as owner presence
PASS item 6: a wrong PIN is denied and spends exactly one try
SKIP item 7: the lockout reserve holds, also against wrong PINs sent at once
     emulated TPM only: it changes dictionary-attack parameters or clears the TPM; run with --emulated-tpm in a swtpm VM
PASS item 8: recipient add and export accept the PIN and the audit log names tpm_pin
PASS item 9: the TCTI trace of an enrollment and approvals holds no PIN or authorization value
SKIP item 10: a cleared TPM is not this TPM
     emulated TPM only: it changes dictionary-attack parameters or clears the TPM; run with --emulated-tpm in a swtpm VM
== dictionary-attack settings of this TPM (record them for the manual)
TPM2_PT_PERMANENT:
TPM2_PT_LOCKOUT_COUNTER: 0x1
TPM2_PT_MAX_AUTH_FAIL: 0x1F
TPM2_PT_LOCKOUT_INTERVAL: 0x258
TPM2_PT_LOCKOUT_RECOVERY: 0x15180
TPM2_PT_MANUFACTURER:
TPM2_PT_VENDOR_STRING_1:
TPM2_PT_FIRMWARE_VERSION_1:
Part 1 done. Cut the power now without a clean shutdown, then run this script again.
```

The record printed the multi-line properties without their values. `504aefb7` prints them; the TPM row above takes
them from the Compose run on the same machine.

## Parts 2 to 4

```
cycle 1: dictionary-attack counter before the cut 1, after the boot 2
PASS power cut 1: the counter rose by at most one
PASS power cut 1: the TPM approver still approves
Cut the power now without a clean shutdown, then run this script again.
```

```
cycle 2: dictionary-attack counter before the cut 2, after the boot 3
PASS power cut 2: the counter rose by at most one
PASS power cut 2: the TPM approver still approves
Cut the power now without a clean shutdown, then run this script again.
```

```
cycle 3: dictionary-attack counter before the cut 3, after the boot 4
PASS power cut 3: the counter rose by at most one
PASS power cut 3: the TPM approver still approves
PASS item 11: removing the TPM approver deletes its blob
passed 15, failed 0, skipped 2
```

## The dictionary-attack settings

| Property | Value | Meaning |
|---|---|---|
| `TPM2_PT_MAX_AUTH_FAIL` | 31 | wrong tries before lockout |
| `TPM2_PT_LOCKOUT_INTERVAL` | 600 s | one failed try is forgotten every 10 minutes |
| `TPM2_PT_LOCKOUT_RECOVERY` | 86400 s | wait after a failed lockout-authorization attempt |

The counter's 1 at the end of part 1 is item 6's wrong PIN. **Every unclean power cut raised it by exactly one** (1, 2,
3, 4): with a DA-protected key in use, the TPM counts an unclean shutdown as a possible failed try. The forgetting
interval runs only while the TPM is powered, so cuts close together add up. The approver still approved after each.

## The emulated-TPM run

| | |
|---|---|
| Script | the same checkout as the hardware run, copied into the VM |
| Package | the same `.deb` as the hardware run: `iron-vault` 0.7.0~alpha-1 |
| Hypervisor | KVM under libvirt on the Geekom A5 Pro (Ubuntu 26.04), machine type `q35` |
| Firmware | OVMF `OVMF_CODE_4M.secboot.fd` with the Microsoft-enrolled variable store; Secure Boot enabled (`mokutil --sb-state`) |
| OS | Ubuntu 26.04.1 LTS server, kernel 7.0.0-44-generic, systemd 259 (259.5-0ubuntu3.4), no disk encryption |
| TPM | `swtpm` TPM 2.0, CRB interface; the script's own check found the emulator's manufacturer before running items 7 and 10 |

```
PASS item 1: the service has no TPM device and links no libtss2
PASS item 2: the helper's account, group and socket
PASS item 3: approver add --kind tpm enrolls, with a 0600 blob
PASS item 4: config approve with the PIN is a 191-byte envelope that survives a restart
PASS item 5: replace, rm and recipient remove accept the PIN as owner presence
PASS item 6: a wrong PIN is denied and spends exactly one try
PASS item 7: the lockout reserve holds, also against wrong PINs sent at once
PASS item 8: recipient add and export accept the PIN and the audit log names tpm_pin
PASS item 9: the TCTI trace of an enrollment and approvals holds no PIN or authorization value
PASS item 10: a cleared TPM is not this TPM
PASS item 11: removing the TPM approver deletes its blob
SKIP item 12: power loss
     hardware only: an emulator's state is not a firmware TPM's; run without --emulated-tpm on the release hardware
passed 11, failed 0, skipped 1
```

Item 7 sent many wrong-PIN connections at once, so it also exercised the helper socket's `MaxConnections=1` under the
installed socket unit, which the `swtpm` integration tests cannot.
