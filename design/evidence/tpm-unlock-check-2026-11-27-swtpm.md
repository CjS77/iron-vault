# TPM unlock check in a `swtpm` VM: lockout and power loss, 2026-11-27

The two items of the [release check](../tpm-unlock.md#release-checks) that need the hypervisor, run in the `swtpm` VM
of the [2026-11-26 run](tpm-unlock-check-2026-11-26.md) (K-326): the lockout item's recovery half, which that run left
to come, and the power-loss item. Both passed.

The owner decided on 2026-11-27 not to rerun the script in the VM. The two gaps it left on 2026-11-26, item 6's
environment half and four item 13 cases, take their evidence from the
[firmware TPM run](tpm-unlock-check-2026-11-27.md) of the same day, which ran the fixed script (K-435, K-436): every
item 13 case ran its check and passed, and item 6's environment was read by hand and holds no key.

## Host

The VM of the [2026-11-26 run](tpm-unlock-check-2026-11-26.md#host), not rebuilt, on the Geekom A5 Pro. Its package
was replaced, before anything below, with the one the firmware TPM run used:

| | |
|---|---|
| Package | `iron-vault` 0.7.0~alpha-1, built from `6a14ea1` with `scripts/build-deb.sh`, installed with `dpkg -i` over the 2026-11-26 build of `35ed0f3` |
| Guest | Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, systemd 259 (259.9-0ubuntu0.1), no disk encryption |
| TPM | `swtpm` under libvirt: `TPM2_PT_MAX_AUTH_FAIL` 0x3, `TPM2_PT_LOCKOUT_INTERVAL` 0x3E8 (1000 s), `TPM2_PT_LOCKOUT_RECOVERY` 0x3E8 |
| Vault | The 2026-11-26 run's, with TPM unlock provisioned at 2026-11-26T22:21:50Z after a reboot (PCR 7 as the firmware measures it) |

## Lockout: recovery

The 2026-11-26 run left the TPM in the lockout it had induced with wrong authorizations on a throwaway
dictionary-attack-protected object ([its record](tpm-unlock-check-2026-11-26.md#lockout-on-the-emulated-tpm-failed)).
The VM was started in that state on 2026-11-27, so this boot is the item's "reboot in lockout":

```
$ sudo tpm2_getcap properties-variable | grep -E 'MAX_AUTH_FAIL|LOCKOUT|inLockout'
  inLockout:                 1
TPM2_PT_LOCKOUT_COUNTER: 0x3
TPM2_PT_MAX_AUTH_FAIL: 0x3
TPM2_PT_LOCKOUT_INTERVAL: 0x3E8
TPM2_PT_LOCKOUT_RECOVERY: 0x3E8
$ cat /proc/uptime
372.66 1469.19
$ sudo iron-vault status | grep -E '^service|host unlock'
service: locked
host unlock: unseal_failed
$ ls -l /run/iron-vault-unlock/unseal-failed
-rw-r--r-- 1 root root 0 Nov 27 13:36 /run/iron-vault-unlock/unseal-failed
```

The handoff unit failed at boot (13:32:11), and again at 13:36:35, when `dpkg -i` restarted the service and its
`Wants=` started the failed unit again. The boot's unit therefore ran the 2026-11-26 package; the restart below runs
the new one. Each failure names the lockout:

```
Nov 27 13:32:11 ivcheck-tpm rm[1111]: WARNING:esys:src/tss2-esys/api/Esys_Load.c:324:Esys_Load_Finish() Received TPM Error
Nov 27 13:32:11 ivcheck-tpm rm[1111]: ERROR:esys:src/tss2-esys/api/Esys_Load.c:112:Esys_Load() Esys Finish ErrorCode (0x00000921)
Nov 27 13:32:11 ivcheck-tpm (rm)[1111]: iron-vault-host-unlock.service: Failed to unseal secret using TPM2: No locks available
Nov 27 13:32:11 ivcheck-tpm (rm)[1111]: iron-vault-host-unlock.service: Failed to set up credentials: No locks available
Nov 27 13:32:11 ivcheck-tpm (rm)[1111]: iron-vault-host-unlock.service: Failed at step CREDENTIALS spawning /bin/rm: No locks available
Nov 27 13:32:11 ivcheck-tpm systemd[1]: iron-vault-host-unlock.service: Main process exited, code=exited, status=243/CREDENTIALS
Nov 27 13:32:11 ivcheck-tpm umount[1182]: umount: /run/iron-vault-unlock: not mounted.
Nov 27 13:32:11 ivcheck-tpm systemd[1]: iron-vault-host-unlock.service: Failed with result 'exit-code'.
Nov 27 13:32:11 ivcheck-tpm systemd[1]: Failed to start iron-vault-host-unlock.service - Iron Vault host unlock handoff.
```

`0x921` is `TPM_RC_LOCKOUT`, and `No locks available` is the `ENOLCK` systemd reports for it. At the default log level
the unit does not print `TPM2 device is in dictionary attack lockout mode`; that line came only from the 2026-11-26
decrypt run by hand with `SYSTEMD_LOG_LEVEL=debug`.

Then the lockout was cleared and the service restarted, with no re-provisioning and no `unlock`:

```
$ sudo tpm2_dictionarylockout --clear-lockout
$ sudo tpm2_getcap properties-variable | grep -E 'LOCKOUT_COUNTER|inLockout'
  inLockout:                 0
TPM2_PT_LOCKOUT_COUNTER: 0x0
$ sudo systemctl restart iron-vault
$ sudo iron-vault status | grep -E '^service|host unlock'
service: ready
host unlock: unlocked
$ ls /run/iron-vault-unlock/unseal-failed
ls: cannot access '/run/iron-vault-unlock/unseal-failed': No such file or directory
```

```
Nov 27 13:39:07 ivcheck-tpm systemd[1]: Starting iron-vault-host-unlock.service - Iron Vault host unlock handoff...
Nov 27 13:39:07 ivcheck-tpm systemd[1]: Finished iron-vault-host-unlock.service - Iron Vault host unlock handoff.
```

The lockout item passes: in lockout a boot starts Locked with `unseal_failed`, the handoff unit's journal names the
lockout, and after `--clear-lockout` a restart of the service reaches Ready.

## Power loss

### What does not cut the TPM's power

`virsh destroy` followed by `virsh start` did not raise `TPM2_PT_LOCKOUT_COUNTER`, also when each boot had reached
`host unlock: unlocked` before the cut. `virsh destroy` sends QEMU `SIGTERM` first, and QEMU's TPM backend then ends
`swtpm` over its control channel, so the emulated TPM does not see an unclean power loss. The number of such cycles was not recorded; none counted.

### The cuts

Each cut killed the VM's `swtpm` and then QEMU with `SIGKILL` from the host, after the boot had reached Ready by host
unlock:

```
pgrep -af 'swtpm.*ivcheck-tpm'
sudo pkill -KILL -f 'swtpm.*ivcheck-tpm'
sudo pkill -KILL -f 'qemu.*guest=ivcheck-tpm'
virsh start ivcheck-tpm
```

After each cut below `TPM2_PT_MAX_AUTH_FAIL`, the boot read the counter one higher than before the cut, and `status`
read `service: ready` and `host unlock: unlocked` with no `unlock` (the owner's record; the readings were not kept).

The boot after the cut that reached `TPM2_PT_MAX_AUTH_FAIL`:

```
$ cat /proc/uptime; sudo tpm2_getcap properties-variable | grep -E 'LOCKOUT_COUNTER|inLockout'
11.04 30.62
  inLockout:                 1
TPM2_PT_LOCKOUT_COUNTER: 0x3
$ sudo iron-vault status | grep -E '^service|host unlock'
service: locked
host unlock: unseal_failed
$ ls -l /run/iron-vault-unlock/unseal-failed
-rw-r--r-- 1 root root 0 Nov 27 17:57 /run/iron-vault-unlock/unseal-failed
```

```
Nov 27 17:57:47 ivcheck-tpm systemd[1]: Starting iron-vault-host-unlock.service - Iron Vault host unlock handoff...
Nov 27 17:57:47 ivcheck-tpm rm[952]: WARNING:esys:src/tss2-esys/api/Esys_Load.c:324:Esys_Load_Finish() Received TPM Error
Nov 27 17:57:47 ivcheck-tpm rm[952]: ERROR:esys:src/tss2-esys/api/Esys_Load.c:112:Esys_Load() Esys Finish ErrorCode (0x00000921)
Nov 27 17:57:47 ivcheck-tpm (rm)[952]: iron-vault-host-unlock.service: Failed to unseal secret using TPM2: No locks available
Nov 27 17:57:47 ivcheck-tpm (rm)[952]: iron-vault-host-unlock.service: Failed to set up credentials: No locks available
Nov 27 17:57:47 ivcheck-tpm (rm)[952]: iron-vault-host-unlock.service: Failed at step CREDENTIALS spawning /bin/rm: No locks available
Nov 27 17:57:47 ivcheck-tpm systemd[1]: iron-vault-host-unlock.service: Main process exited, code=exited, status=243/CREDENTIALS
Nov 27 17:57:47 ivcheck-tpm umount[998]: umount: /run/iron-vault-unlock: not mounted.
Nov 27 17:57:47 ivcheck-tpm systemd[1]: iron-vault-host-unlock.service: Failed with result 'exit-code'.
Nov 27 17:57:47 ivcheck-tpm systemd[1]: Failed to start iron-vault-host-unlock.service - Iron Vault host unlock handoff.
```

### After the lockout ends

The same boot was left running for one `TPM2_PT_LOCKOUT_INTERVAL`. The counter fell by one, the TPM left lockout, and
a restart of the service reached Ready with no `unlock` and no re-provisioning:

```
$ sleep 860; cat /proc/uptime; sudo tpm2_getcap properties-variable | grep -E 'LOCKOUT_COUNTER|inLockout'
1018.80 4056.37
  inLockout:                 0
TPM2_PT_LOCKOUT_COUNTER: 0x2
$ sudo iron-vault status
service: locked
profile: protected
vault: locked
vault id: unknown
approval committed: unknown while the vault is locked
approval highest reserved: unknown while the vault is locked
memory protection: locked against swap
host unlock: unseal_failed
recovery last checked: 2026-11-26 (today)
credentials: unknown while the vault is locked
$ sudo systemctl restart iron-vault
$ sudo iron-vault status | grep -E '^service|host unlock'
service: ready
host unlock: unlocked
$ ls /run/iron-vault-unlock/unseal-failed
ls: cannot access '/run/iron-vault-unlock/unseal-failed': No such file or directory
```

The power-loss item passes: each cut after a boot's unseal added one to the counter, every boot below
`TPM2_PT_MAX_AUTH_FAIL` reached Ready with no `unlock`, the boot in lockout started Locked with `unseal_failed`, and it
reached Ready once the lockout ended and the service restarted.

`recovery last checked: 2026-11-26 (today)` on 2026-11-27 is a fault in `status`'s wording, not in this check: the
service counts whole days since the check, and the check was under a day old.
