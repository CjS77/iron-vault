# TPM unlock check, 2026-11-26

A first run of [`tpm-unlock-check.sh`](../../scripts/release/tpm-unlock-check.sh) in an Ubuntu 26.04 VM with an
emulated TPM (`swtpm`) and OVMF Secure Boot (K-326). **The run does not yet meet the
[release check](../tpm-unlock.md#release-checks):** 18 items passed, 6 failed and 1 was skipped. Every failure was
caused by the script, not the package:

- **Item 6**, the service's environment: the script could never pass this check. Read by hand, the environment holds no
  age secret key ([below](#item-6-the-services-environment-by-hand)). K-435 fixes the script.
- **Item 13**: one case read the previous case's journal warnings, and the four cases after it failed because the first
  failure left its sealed blob behind ([below](#item-13)). Those four cases never ran the check they name. K-436 fixes
  the script.

The hypervisor item **lockout failed because of the product**: in dictionary-attack lockout, the unseal is refused
([below](#lockout-on-the-emulated-tpm-failed)). The design's analysis of that state did not hold for `systemd-creds`.
The owner accepted the behaviour on 2026-11-26, and the design and the item's expectation now say so
([Power loss and dictionary-attack state](../tpm-unlock.md#power-loss-and-dictionary-attack-state)).

Still to come, before the gate is met:

- the lockout item against its new expectation: the recovery after the lockout is cleared;
- a rerun of the script on a fresh VM once K-435 and K-436 land, for items 6 and 13;
- the power-loss item on the `swtpm` VM;
- the run on the Geekom A5 Pro's AMD firmware TPM, for the non-destructive items and power loss.

## Host

| | |
|---|---|
| Script | `35ed0f3` (docs(design): name exec-credential.c in the systemd 259 citation and fix wording) |
| Package | `iron-vault` 0.7.0~alpha-1, built from that commit with `scripts/build-deb.sh` |
| Hypervisor | KVM under libvirt, machine type `q35` with SMM, 4 vCPUs, 8 GiB |
| Firmware | OVMF `OVMF_CODE_4M.secboot.fd` with the Microsoft-enrolled variable store `OVMF_VARS_4M.ms.fd`; Secure Boot enabled (`mokutil --sb-state`) |
| Guest | Fresh Ubuntu 26.04 server cloud image with a cloud-init seed: Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, systemd 259 (259.9-0ubuntu0.1), no disk encryption |
| TPM | `swtpm` TPM 2.0, CRB interface; `has-tpm2`: `yes`, all five components, and the three `libtss2` libraries; `TPM2_PT_MAX_AUTH_FAIL` 0x3 |
| Swap | 2 GiB file, `/swap.img` |

The guest was rebooted once after first-boot setup and before the package was installed, so PCR 7 had settled. The
three parts ran with `--deb` naming the installed package, either side of a guest reboot (`sudo reboot`).

## Part 1

```
tpm-unlock-check (part 1) on Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, 2026-11-26T22:10:48Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: kvm, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 1: PrivateDevices=yes, no TPM in DeviceAllow=, no tpm node in the service's /dev
PASS item 2a: with the service running, the helper, the handoff unit and init --host-unlock enrol; the vault is Ready
PASS item 4: recovery check opens the vault; identity.age has three X25519 stanzas
PASS item 5: the handoff is a 0400 service-owned file on a ramfs in a root 0711 mount; ordinary accounts read nothing
4 passed, 0 failed, 0 skipped so far. Reboot now (sudo reboot), then run this command again.
```

## Part 2

```
tpm-unlock-check (part 2) on Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, 2026-11-26T22:12:13Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: kvm, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 2b: after a reboot the service is Ready with no unlock, and vault.host-unlock says unlocked
PASS item 3a: kill -9 reaches Ready again with no unlock, and the handoff unit did not run again
PASS item 3b: reinstalling the same .deb reaches Ready again with no unlock, and the handoff unit did not run again
FAIL item 6: no age secret key under /etc or /var or in the service's environment
     cannot read the service's environment
PASS item 6: no age secret key in swap
PASS item 12: nothing but the admin socket listens
PASS item 8a: lock leaves locked-by-owner; kill -9 restarts the service Locked with owner_locked
10 passed, 1 failed, 0 skipped so far. Reboot now (sudo reboot), then run this command again.
```

### Item 6: the service's environment, by hand

The script tests `/proc/<pid>/environ` with `[ -s … ]` before it reads the file. procfs reports a size of 0 for that
file, so the test is always false and the check cannot pass (K-435). The disk half of the item had already passed: the
script checks the service's environment only after the scan of `/etc` and `/var` has found its planted key and no
other. The environment was read by hand in the same boot, before the reboot to part 3, as root in the guest:

```
# pid=$(systemctl show -p MainPID --value iron-vault.service); echo "pid $pid"
pid 1901
# tr '\0' '\n' </proc/$pid/environ | wc -l
10
# tr '\0' '\n' </proc/$pid/environ | grep -acE 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}' || true
0
```

The 10 lines show the read works; none of them holds an age secret key. This is the item's environment evidence until a
rerun of the fixed script.

## Part 3

```
tpm-unlock-check (part 3) on Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, 2026-11-26T22:16:24Z
systemd 259 (259.9-0ubuntu0.1), virtualisation: kvm, SecureBoot enabled
tpm: The 'systemd-creds has-tpm2' command has been replaced by 'systemd-analyze has-tpm2'. Redirecting invocation. yes +firmware +driver +system +subsystem +libraries   +libtss2-esys.so.0   +libtss2-rc.so.0   +libtss2-mu.so.0 , swap: /swap.img
PASS item 8b: the owner lock holds across a reboot; unlock removes it; kill -9 then reaches Ready
PASS item 10: retiring TPM unlock leaves the service Locked with absent, the handoff unit skipped, no unseal-failure file
PASS item 7: the handoff unit started after the service: recipient remove of that recipient is refused
PASS item 9: PCR 7 extended: unseal_failed in the record and status, the root-owned file, unlock works, re-provisioning restores
PASS item 11: TPM2_PT_LOCKOUT_COUNTER is unchanged by item 9
PASS item 13: an unencrypted root warns; yes | and a terminal no seal nothing; a terminal yes seals and records
FAIL item 13: a LUKS root opened by passphrase only gives no warning, and the record says so
     unexpected warnings: age1aak6adl93vj87u8etxltqxs9sl86pg0whsqkusn7emu8qanxsyvqmwexey
     sealed /etc/iron-vault-host/host-unlock.cred (--with-key=tpm2, PCR 7); enrol the recipient key printed above
PASS item 13: with cryptsetup missing the helper warns that it could not check
FAIL item 13: a crypttab key file warns
     error: /etc/iron-vault-host/host-unlock.cred exists; move it aside first, then enrol the new identity
FAIL item 13: a clevis token warns
     error: /etc/iron-vault-host/host-unlock.cred exists; move it aside first, then enrol the new identity
FAIL item 13: a PIN-less systemd-tpm2 slot warns
     /var/lib/ivcheck-tpm-unlock-check/portable.key has 0644 mode that is too permissive, please adjust the ownership and access mode.
     New TPM2 token enrolled as key slot 1.
     error: /etc/iron-vault-host/host-unlock.cred exists; move it aside first, then enrol the new identity
     Wiped slot 1.
FAIL item 13: a systemd-tpm2 slot that needs a PIN gives no warning
     /var/lib/ivcheck-tpm-unlock-check/portable.key has 0644 mode that is too permissive, please adjust the ownership and access mode.
     New TPM2 token enrolled as key slot 1.
     error: /etc/iron-vault-host/host-unlock.cred exists; move it aside first, then enrol the new identity
     Wiped slot 1.
  Physical volume "/dev/mapper/ivcheck-crypt" successfully created.
  Volume group "ivcheckvg" successfully created
  Logical volume "lv" created.
PASS item 13: LVM on a passphrase-only LUKS root gives no warning
SKIP item 14: the helper stops on a release neither supported nor allowed
     this is Ubuntu 26.04; run this script on Debian 12 or another release
18 passed, 6 failed, 1 skipped (a skipped item has no evidence from this host)
```

The `age1...` line is the recipient key of the identity the helper sealed in that case; it is public.

The summary also printed the hypervisor instructions with this TPM's values: `TPM2_PT_MAX_AUTH_FAIL` 0x3 and
`TPM2_PT_LOCKOUT_COUNTER` 0x0.

### Item 13

- **LUKS, passphrase only.** The helper printed no warning and no `accepted with` line, so it found nothing to warn
  about, which is the expected result. The script still failed the case. It reads the journal for the helper's warnings
  from a start time in whole seconds. The case before, the unencrypted root, logs `auth.warning` lines on purpose, and
  tearing down and rebuilding the scratch volume can take under a second, so the read can start within the earlier
  case's second and pick up its warnings. The LVM-on-LUKS case makes the same check after slower setup, and passed.
- **Key file, clevis, PIN-less TPM slot, TPM slot with a PIN.** On a failure the script returns before it removes the
  blob and record it sealed, so the helper refused each later case on the same volume because the blob already existed.
  None of these four cases ran its check, so this run is no evidence for them.
- **The `0644` notice** is `systemd-cryptenroll` warning about the script's scratch key file, which the script creates
  under the default umask. It does not affect the result.

K-436 fixes all three in the script. Three cases count as evidence from this run: the unencrypted root (with `yes |`
and the terminal answers), cryptsetup missing, and LVM on a passphrase-only LUKS root.

## Lockout on the emulated TPM: failed

The hypervisor item failed, and the failure is the product's: **a TPM in dictionary-attack lockout stops the unseal**,
which the [analysis](../tpm-unlock.md#power-loss-and-dictionary-attack-state) says it does not.

After part 3 the guest was rebooted, TPM unlock was provisioned again (the acceptance record is stamped
`2026-11-26T22:21:50Z`) and the guest rebooted. A throwaway object without `noda` then took three wrong authorizations,
as the script's instructions give, and the guest was rebooted at 22:31:34. The handoff unit failed and the service
started Locked:

```
Nov 26 22:31:40 ivcheck-tpm rm[1108]: WARNING:esys:src/tss2-esys/api/Esys_Load.c:324:Esys_Load_Finish() Received TPM Error
Nov 26 22:31:40 ivcheck-tpm rm[1108]: ERROR:esys:src/tss2-esys/api/Esys_Load.c:112:Esys_Load() Esys Finish ErrorCode (0x00000921)
Nov 26 22:31:40 ivcheck-tpm (rm)[1108]: iron-vault-host-unlock.service: Failed to unseal secret using TPM2: No locks available
Nov 26 22:31:40 ivcheck-tpm (rm)[1108]: iron-vault-host-unlock.service: Failed to set up credentials: No locks available
Nov 26 22:31:41 ivcheck-tpm systemd[1]: iron-vault-host-unlock.service: Main process exited, code=exited, status=243/CREDENTIALS

$ sudo iron-vault status | grep -E '^service|host unlock'
service: locked
host unlock: unseal_failed
$ sudo tpm2_getcap properties-variable | grep -E 'LOCKOUT_COUNTER|inLockout'
  inLockout:                 1
TPM2_PT_LOCKOUT_COUNTER: 0x3
```

`0x921` is `TPM_RC_LOCKOUT`. The storage root key at `0x81000001` has `noda`, in this VM and on the Geekom A5 Pro's
fTPM alike (`tpm2_readpublic`: `fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt`, raw
`0x30472`), so that key is not what the lockout blocked. Once the lockout was cleared, the lockout was induced again the
same way, and a decrypt run by hand in that state, with the plaintext sent to `/dev/null`, failed the same way:

```
$ sudo SYSTEMD_LOG_LEVEL=debug systemd-creds decrypt --name=host-unlock /etc/iron-vault-host/host-unlock.cred - >/dev/null
...
Creating primary key on TPM.
Successfully created primary key on TPM in 4ms.
Loading HMAC key into TPM for shard 0.
Loading object into TPM.
WARNING:esys:src/tss2-esys/api/Esys_Load.c:324:Esys_Load_Finish() Received TPM Error
ERROR:esys:src/tss2-esys/api/Esys_Load.c:112:Esys_Load() Esys Finish ErrorCode (0x00000921)
TPM2 device is in dictionary attack lockout mode.
Failed to unseal secret using TPM2: No locks available
exit 1
```

`systemd-creds` creates a transient primary key and loads the sealed object under it. In systemd v259
[`creds-util.c`](https://github.com/systemd/systemd/blob/v259/src/shared/creds-util.c) calls `tpm2_seal` with
`ret_srk` `NULL` (line 967) and `tpm2_unseal` with `srk` `NULL` (line 1372), so
[`tpm2-util.c`](https://github.com/systemd/systemd/blob/v259/src/shared/tpm2-util.c) makes that key from
`tpm2_get_legacy_template` (lines 1185–1236 for the template, 5453–5466 to seal, 5634 to unseal). The legacy template has
no `TPMA_OBJECT_NODA`. `TPM2_Load` authorizes the parent, so the lockout refuses the load before the PCR 7 policy is
reached. v255's `creds-util.c` passes no SRK either. systemd v262 adds credentials pinned to the SRK
(`CRED_AES256_GCM_BY_TPM2_HMAC_PINNED_SRK`); v259 and v261 do not have them.

## Not covered

- **Item 14** needs a release that is neither supported nor allowed, and was skipped.
- **Power loss** is run from the hypervisor, and is still to come. Since the unseal uses a dictionary-attack-protected
  authorization, each unclean power loss is expected to add one to the counter.
- **Hardware.** This TPM is emulated; the run on a machine's firmware TPM is still to come.
