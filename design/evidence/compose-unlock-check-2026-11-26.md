# Compose host unlock check on TPM hardware, 2026-11-26

A run of [`compose-unlock-check.sh`](../../scripts/release/compose-unlock-check.sh) on a machine's firmware TPM, beside
the [2026-11-11 run](compose-unlock-check-2026-11-11.md) on an emulated one. It adds what a VM cannot show:
`systemd-creds` sealing and unsealing on an AMD firmware TPM, with PCR 7 measured by real UEFI firmware, across a real
power cycle. It passed every item, with none skipped: all 14 items, 5 in part 1 and 9 in part 2. The
[implementation spec §3](../implementation-specification.md#3-implementation-gates-and-unresolved-details) gate was
already met by the earlier run and did not wait for this one (K-305).

## Host

| | |
|---|---|
| Commit | `06129eb` (fix(packaging): give the 0.6.0 changelog entry a later date than 0.5.0) |
| Machine | Geekom A5 Pro (AMD Ryzen), BIOS 2.42, booted from a spare drive with a clean install |
| OS | Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, systemd 259 (259.9-0ubuntu0.1) |
| TPM | AMD firmware TPM (fTPM): `TPM2_PT_MANUFACTURER` 0x414D4400 (`AMD`), `TPM2_PT_FIRMWARE_VERSION_1` 0x30057, `TPM2_PT_FIRMWARE_VERSION_2` 0x5 |
| `has-tpm2` | `yes`, all five components, and the three `libtss2` libraries |
| Swap | `/swap.img` |
| Docker | 29.1.3, Compose 2.40.3 |

Part 1 and part 2 ran either side of a power cycle of the machine.

## Part 1

```
compose-unlock-check (part 1) on Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, 2026-11-26T15:39:06Z
docker 29.1.3, compose 2.40.3+ds1-0ubuntu1, systemd 259 (259.9-0ubuntu0.1)
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
age1dj67vjs3pnhy6p4ft2rn0kg8rgymh6ucwgyvrlv3lcphre6f0duqgm8eej
PASS the stack starts with the handoff in place
PASS init --host-unlock then compose restart: Ready with no unlock, vault.host-unlock unlocked
PASS recovery check with the recovery key opens the same vault ID
PASS identity.age has exactly three X25519 stanzas and no scrypt stanza
PASS the handoff is a 0400 service-owned file on a host ramfs
5 passed, 0 failed so far. Reboot now (sudo reboot), then run the second part:
  sudo ~/iron-vault/scripts/release/compose-unlock-check.sh --i-know-this-is-a-disposable-vm --after-reboot
```

The `age1...` line is the host unlock identity's public recipient, which the provisioning script prints. The last line
printed the checkout's absolute path; it is shortened to `~` here.

## Part 2

```
compose-unlock-check (part 2) on Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, 2026-11-26T15:44:09Z
docker 29.1.3, compose 2.40.3+ds1-0ubuntu1, systemd 259 (259.9-0ubuntu0.1)
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS after a host reboot the stack is Ready unattended
PASS unit stopped, restart: Locked with absent; passphrase unlock reaches Ready
PASS credential sealed for another key: Locked with refused not_a_recipient
PASS the first credential back, restart: Ready again
PASS the key scanner finds a planted key in a stream and in a file
PASS no age secret key in the image, docker inspect or the service environment
PASS no age secret key under /etc, /var or the named volumes
     skipped 100 keys in published crate sources (*/usr/local/cargo/registry/src/*)
PASS no age secret key in swap
PASS only the admin socket and the request listeners listen: no signing oracle
14 passed, 0 failed, 0 skipped (a skipped item has no evidence from this host)
```

Part 2's summary line includes part 1's 5 passes, which it loads from the saved state. The 100 skipped keys are the
crate test vectors the [2026-11-11 run](compose-unlock-check-2026-11-11.md#part-2) explains.

## Notes

- **systemd 259 renamed `has-tpm2`.** It answers `systemd-creds has-tpm2` with a notice and runs
  `systemd-analyze has-tpm2` instead, so the script's preflight and banner still work. The notice is the banner's
  `tpm:` line's first sentence.
- **Ubuntu 26.04, not 24.04.** The 2026-11-11 run used Ubuntu 24.04.5. This run shows the Compose host unlock on the
  next LTS, systemd 259 and kernel 7.0. It is not evidence for the Protected profile's TPM unlock, whose release check
  is [`tpm-unlock-check.sh`](../../scripts/release/tpm-unlock-check.sh) on Ubuntu 24.04
  ([tpm-unlock.md](../tpm-unlock.md)).

## Not covered

- The banner does not print the Secure Boot state, and the run did not record it.
- The caller isolation check, [`compose-check.sh`](../../scripts/release/compose-check.sh), was not part of this run.
