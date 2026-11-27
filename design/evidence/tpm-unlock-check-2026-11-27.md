# TPM unlock check on TPM hardware, 2026-11-27

A run of [`tpm-unlock-check.sh`](../../scripts/release/tpm-unlock-check.sh) on a machine's firmware TPM (K-326), beside
the [2026-11-26 run](tpm-unlock-check-2026-11-26.md) in a `swtpm` VM. It covers the gate's firmware TPM run: the
non-destructive items and the power-loss item ([release checks](../tpm-unlock.md#release-checks)).

The script counted 23 items passed, 1 failed and 1 skipped. The failure, item 6's disk scan, was caused by files left on
the host by earlier release checks, not by the package. Both halves of item 6 were then checked by hand in the same boot
and passed ([below](#item-6-by-hand)). Item 14 was skipped, as on every Ubuntu 26.04 host. Every item 13 case ran its
check and passed, which the VM run could not show before K-436.

The power-loss item passed ([below](#power-loss)): three hard power cuts and one orderly power-off, each after a boot's
unseal, added at most one to `TPM2_PT_LOCKOUT_COUNTER` each, and every boot reached Ready with no `unlock`. The
orderly power-off added one and the last cut none, which the expected model does not explain.

## Host

| | |
|---|---|
| Script | `6a14ea1` (docs: unlock --recovery runs from Ready or Unavailable after lock) |
| Package | `iron-vault` 0.7.0~alpha-1, built from that commit with `scripts/build-deb.sh` |
| Machine | Geekom A5 Pro (AMD Ryzen), BIOS 2.42, booted from a spare drive: the machine of the [Compose host unlock run](compose-unlock-check-2026-11-26.md) and the [TPM approval signer check](tpm-approver-check-2026-11-26.md) |
| Firmware | UEFI with Secure Boot enabled |
| OS | Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, systemd 259 (259.9-0ubuntu0.1) |
| TPM | AMD firmware TPM (fTPM), as recorded in the Compose run: `TPM2_PT_MANUFACTURER` 0x414D4400 (`AMD`), `TPM2_PT_FIRMWARE_VERSION_1` 0x30057, `TPM2_PT_FIRMWARE_VERSION_2` 0x5; `TPM2_PT_MAX_AUTH_FAIL` 0x1F, `TPM2_PT_LOCKOUT_COUNTER` 0x0 at the end of part 3 |
| `has-tpm2` | `yes`, all five components, and the three `libtss2` libraries |
| Swap | `/swap.img` |

The vault and the Compose stack of the earlier checks were removed before part 1. The three parts ran with `--deb`
naming the installed package, either side of a clean reboot (`sudo reboot`); no power cut came before part 3.

## Part 1

```
tpm-unlock-check (part 1) on Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, 2026-11-27T08:43:27Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: none, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 1: PrivateDevices=yes, no TPM in DeviceAllow=, no tpm node in the service's /dev
PASS item 2a: with the service running, the helper, the handoff unit and init --host-unlock enrol; the vault is Ready
PASS item 4: recovery check opens the vault; identity.age has three X25519 stanzas
PASS item 5: the handoff is a 0400 service-owned file on a ramfs in a root 0711 mount; ordinary accounts read nothing
4 passed, 0 failed, 0 skipped so far. Reboot now (sudo reboot), then run this command again.
```

## Part 2

The scan's list of files ran to many lines; the paste kept the first two, and the [hand check](#item-6-by-hand) below
accounts for all of them.

```
tpm-unlock-check (part 2) on Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, 2026-11-27T08:44:59Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: none, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 2b: after a reboot the service is Ready with no unlock, and vault.host-unlock says unlocked
PASS item 3a: kill -9 reaches Ready again with no unlock, and the handoff unit did not run again
PASS item 3b: reinstalling the same .deb reaches Ready again with no unlock, and the handoff unit did not run again
FAIL item 6: no age secret key under /etc or /var or in the service's environment
     files holding an age secret key:
           1 /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/src/crates/iron-vault/src/audit/corruption_tests.rs
           1 /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/src/crates/iron-vault/src/cli/console/tests.rs
     [...]
PASS item 6: no age secret key in swap
PASS item 12: nothing but the admin socket listens
PASS item 8a: lock leaves locked-by-owner; kill -9 restarts the service Locked with owner_locked
10 passed, 1 failed, 0 skipped so far. Reboot now (sudo reboot), then run this command again.
```

### Item 6 by hand

**Why the scan failed.** The Compose run on this machine built its image with `COPY . .`
([`packaging/compose/Dockerfile`](../../packaging/compose/Dockerfile)), so containerd's build snapshots under
`/var/lib/containerd` hold copies of the repository and of the cargo registry. The repository's test fixtures and the
`age` crate's test data contain age secret keys. The disks of the `swtpm` VMs from the earlier runs are under
`/var/lib/libvirt/images`. The script's scan finds all of these.

**What the failure hid.** The script returns as soon as the disk scan finds a key, so it never read the service's
environment on this boot.

Both halves were checked by hand as root in the same boot as part 2, with the service Locked by owner (item 8a), before
the reboot to part 3. The key lists were written to `/tmp`, outside the scanned trees, and shredded afterwards.

```
re="AGE-SECRET-""KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"
find /etc /var -xdev -type f -exec grep -alE "$re" {} + | sort >/tmp/item6-hits
```

```
files with a key: 120
```

Every one of the 120 files is in a containerd snapshot (snapshot 3 and 12: copies of the repository; snapshot 13: the
cargo registry) or is one of the two VM disks, `ivcheck-tpm.qcow2` and `ivtpm.qcow2`. The keys in those files, less
every key in the repository checkout (`grep -rhoE "$re"`, excluding `target` and `.git`), left 5. Each was matched to
the files that hold it; only its public key was printed:

| Key | Public key | Found only in |
|---|---|---|
| 1 | `age1f3ygt5e2d2h7d6dae2tnwgy4y6f0kwhvpa64cre0k2gprv2r8qnst4j00y` | `age-0.12.1/tests/testdata/testkit/armor_no_match` (snapshot 13) |
| 2 | `age1uc8zlurjyjpenrslc2thyl28u7ylz6x8c2g9yphvjha6xm8ppf3slq0l25` | `age-0.12.1/tests/testdata/fail_large_filekey_x25519_key.txt` (snapshot 13) |
| 3 | `age1xmwwc06ly3ee5rytxm9mflaz2u56jjj36s0mypdrwsvlul66mv4q47ryef` | `age-0.12.1/tests/testdata/testkit/armor` (snapshot 13) |
| 4 | `age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa` | `age-0.12.1/src/identity.rs` and `src/native/x25519.rs` (snapshot 13) |
| 5 | `age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z` | `/var/lib/libvirt/images/ivcheck-tpm.qcow2` and `ivtpm.qcow2` |

This run's host unlock recipient was `age1zaj50z0af4seewy3e26w6lz8g07xr8vxwcj396mue0cqt8ctpuaqrmtwen`, which is none
of the five. Key 5 is in the disks of two separate VMs, so it is content of those images, not of this host. Neither VM had run since the day
before: `ivcheck-tpm.qcow2` was last written at 2026-11-26 22:48:58 UTC and `ivtpm.qcow2` at 22:49:01 UTC, ten hours
before part 1 made this vault.

**The environment**, read the way the fixed script reads it:

```
pid=$(systemctl show -p MainPID --value iron-vault.service); echo "pid $pid"
tr "\0" "\n" </proc/$pid/environ | wc -l
tr "\0" "\n" </proc/$pid/environ | grep -acE "$re" || true
```

```
pid 3600
10
0
```

Ten lines were read, and none holds an age secret key. Item 6 passes on this host: no key from the package or its
vault is under `/etc` or `/var`, in the service's environment, or in swap.

## Part 3

```
tpm-unlock-check (part 3) on Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, 2026-11-27T08:57:04Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: none, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 8b: the owner lock holds across a reboot; unlock removes it; kill -9 then reaches Ready
PASS item 10: retiring TPM unlock leaves the service Locked with absent, the handoff unit skipped, no unseal-failure file
PASS item 7: the handoff unit started after the service: recipient remove of that recipient is refused
PASS item 9: PCR 7 extended: unseal_failed in the record and status, the root-owned file, unlock works, re-provisioning restores
PASS item 11: TPM2_PT_LOCKOUT_COUNTER is unchanged by item 9
PASS item 13: an unencrypted root warns; yes | and a terminal no seal nothing; a terminal yes seals and records
PASS item 13: a LUKS root opened by passphrase only gives no warning, and the record says so
PASS item 13: with cryptsetup missing the helper warns that it could not check
PASS item 13: a crypttab key file warns
PASS item 13: a clevis token warns
PASS item 13: a PIN-less systemd-tpm2 slot warns
PASS item 13: a systemd-tpm2 slot that needs a PIN gives no warning
  Physical volume "/dev/mapper/ivcheck-crypt" successfully created.
  Volume group "ivcheckvg" successfully created
  Logical volume "lv" created.
PASS item 13: LVM on a passphrase-only LUKS root gives no warning
SKIP item 14: the helper stops on a release neither supported nor allowed
     this is Ubuntu 26.04; run this script on Debian 12 or another release
23 passed, 1 failed, 1 skipped (a skipped item has no evidence from this host)
```

The summary then printed the hypervisor instructions with this TPM's values: `TPM2_PT_MAX_AUTH_FAIL` 0x1F and
`TPM2_PT_LOCKOUT_COUNTER` 0x0. Their power-loss and lockout expectations predate the owner's acceptance of lockout
stopping the unseal (2026-11-26); the power-loss item below follows the
[release check](../tpm-unlock.md#release-checks) instead.

## Power loss

**Set up.** After part 3 the machine was rebooted, so PCR 7 no longer held item 9's extension, and TPM unlock was
provisioned again by the install guide's steps: `unlock`, the helper with `--server`, a start of the handoff unit, and
`recipient add --host-unlock` (recipient `age1ksk7w7cz7jk9qrg2822aehfr3vvcvv79z76wqcxhacz53t8jlf0s7rlp6j`, label
`a5 power loss`). A reboot then reached Ready by host unlock.

**The disk passphrase.** The root is LUKS2 on `nvme0n1p3` with one keyslot, a passphrase (`systemd-cryptenroll`:
slot 0, `password`), so every cold boot waits at the disk prompt before the handoff unit can run. The TPM is powered
while it waits, and the counter falls by one per `TPM2_PT_LOCKOUT_INTERVAL` (600 s) of powered time, so a reading taken
more than 600 s after power-on can miss an increment. From cut 2 on, the passphrase was typed at once and the counter
read with `/proc/uptime`.

Each reading is `tpm2_getcap properties-variable` (`TPM2_PT_LOCKOUT_COUNTER`, `inLockout`) and `iron-vault status`
(`service`, `host unlock`). The boots, from `journalctl --list-boots` and the last lines of each boot's journal:

| Boot | Journal (UTC) | Ended by | Reading |
|---|---|---|---|
| −4 | 09:10:12 – 09:13:48 | cut 1 | before the cut: counter 0x0, `inLockout` 0; `ready`, `unlocked` |
| −3 | 09:14:40 – 10:17:12 | cut 2 | at 680 s uptime (the disk prompt was answered at 635 s): 0x0, 0; `ready`, `unlocked` |
| −2 | 10:17:40 – 10:19:19 | an orderly power-off (`systemd-poweroff`, `Shutting down`) from a press of the power button | at 60 s uptime: 0x1, 0; `ready`, `unlocked` |
| −1 | 10:19:44 – 10:21:17 | cut 3 (the journal stops with no shutdown) | before the cut: 0x2 |
| 0 | from 10:23:05 | | at 22 s uptime: 0x2, 0; `ready`, `unlocked` |

- **Cut 1** read 0 before and 0 after, but the reading came at 680 s, after one interval of decay; it shows the cut
  added at most one, not whether it added any.
- **Cut 2** raised the counter from 0 (nothing raises it while the machine stays up) to 1.
- **The orderly power-off** raised it from 1 (at 60 s of boot −2) to 2 (before cut 3, in boot −1). Neither boot was
  up long enough for the counter to decay.
- **Cut 3** left it at 2 (before the cut, and at 22 s of boot 0).

Every power-off added at most one, and every boot reached Ready with `host unlock: unlocked` and no `unlock`. The
counter peaked at 2 of `TPM2_PT_MAX_AUTH_FAIL` 31 and never entered lockout.

Cut 2 matches the [TPM approval signer check](tpm-approver-check-2026-11-26.md) on the same chip, where each cut added
one: the unseal's parent key has no `noda`
([lockout on the emulated TPM](tpm-unlock-check-2026-11-26.md#lockout-on-the-emulated-tpm-failed)), so an unclean
power loss after it counts as a dictionary-attack event, as the
[design](../tpm-unlock.md#power-loss-and-dictionary-attack-state) expects. Two steps do not fit that model, and this
run does not explain them: the orderly power-off, after which Linux sends `TPM2_Shutdown`, added one, and cut 3, after
a boot whose unseal succeeded, added none.

## Not covered

- **Item 14** needs a release that is neither supported nor allowed, and was skipped.
- **Lockout** is for an emulated TPM only and is never run on a real machine's TPM.
