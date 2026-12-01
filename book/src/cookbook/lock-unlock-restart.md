# Lock, unlock and restart

*Checked with `iron-vault 0.2.0-alpha (features: dev-mode)`, built from `main` at `378d57d`.*

Lock the service, see what callers get while it is Locked, unlock it, and restart it. `lock` clears the vault identity
and cached secrets from the service's memory, or warns that a request still holds some. To open the vault again, use the
vault passphrase, or the recovery key (`unlock --recovery`). See [service states](../reference/states.md).

## Prerequisites

- The service running and Ready, with the `me` caller and `httpbin` route from [getting started](getting-started.md).
- The vault passphrase.

## Steps

### 1. Lock

```sh
iron-vault lock
iron-vault status
```

```text
locked
service: locked
profile: development — no isolation from malware running as alice
vault: locked
vault id: unknown
approval committed: unknown while the vault is locked
approval highest reserved: unknown while the vault is locked
memory protection: NOT protected, swap protection unavailable (RLIMIT_MEMLOCK soft limit is 8315834368 bytes, not unlimited)
recovery last checked: never (reminders counting since 2026-11-07)
credentials: unknown while the vault is locked
listener loopback: http://127.0.0.1:7878
```

`status` exits with 4 while the service is not Ready.

### 2. See what callers get

The listener stays open:

```sh
AUTH="Proxy-Authorization: Bearer $(cat ~/.iron-vault-tokens/me)"
curl -si -H "$AUTH" http://127.0.0.1:7878/httpbin/headers
```

```text
HTTP/1.1 503 Service Unavailable
content-type: text/plain; charset=utf-8
content-length: 6

locked
```

The log records it as `"status":503,"outcome":"failure","reason":"locked"`.

### 3. Unlock

```sh
iron-vault unlock
```

```text
Vault passphrase:
the vault is unlocked: the service is Ready
```

A wrong passphrase changes nothing:

```text
iron-vault: the service answered error 14 (unlock-denied): wrong passphrase
```

After 5 wrong vault passphrases, `unlock` is refused for a cooldown that starts at 30 s and doubles up to 15 min.
`lock` does not clear the count.

The log (trimmed):

```json
{"event":"service.lock-transition","from_state":"ready","to_state":"locked"}
{"event":"vault.unlock-refused","refusal":"wrong_passphrase"}
{"event":"service.lock-transition","from_state":"locked","to_state":"checking"}
{"event":"service.lock-transition","from_state":"checking","to_state":"ready"}
```

### 4. Restart

Stop the service with Ctrl-C in its terminal, and start it again with the
command from [getting started](getting-started.md#2-start-the-service):

```sh
iron-vault serve --log-to-stdout | tee -a ~/iron-vault-dev.log
```

It comes back Locked:

```sh
iron-vault status | head -3
curl -si -H "$AUTH" http://127.0.0.1:7878/httpbin/headers | head -1
```

```text
service: locked
profile: development — no isolation from malware running as alice
vault: locked
HTTP/1.1 503 Service Unavailable
```

Unlock it:

```sh
iron-vault unlock
iron-vault status
```

```text
Vault passphrase:
the vault is unlocked: the service is Ready
service: ready
profile: development — no isolation from malware running as alice
vault: unlocked
vault id: 8c597c79-…
approval committed: 9
approval highest reserved: 9
memory protection: NOT protected, swap protection unavailable (RLIMIT_MEMLOCK soft limit is 8315834368 bytes, not unlimited)
recovery last checked: never (reminders counting since 2026-11-07)
credential httpbin_key: healthy
listener loopback: http://127.0.0.1:7878
```

### 5. Expect `429` for a moment

The rate limit [starts empty](../reference/configuration.md#rate_limit-the-token-bucket) on every unlock. Straight after it:

```sh
curl -si -H "$AUTH" http://127.0.0.1:7878/httpbin/headers | head -1
sleep 6
curl -si -H "$AUTH" http://127.0.0.1:7878/httpbin/headers | head -1
```

```text
HTTP/1.1 429 Too Many Requests
HTTP/1.1 200 OK
```

## A lock survives a restart

`lock` writes the [owner-lock file](../reference/files.md#the-state-directory). While the file is there, a service that
starts after a restart, crash or reboot goes to Locked, even with a host unlock (Docker Compose, or [TPM
unlock](tpm-unlock.md)) set up. The log then has `vault.host-unlock` with `host_unlock_outcome` `owner_locked`, except
in development mode, which tries no host unlock. Once a passphrase `unlock` or `unlock --recovery` opens the vault, it
tries to remove the file, and warns if that fails.

## In a protected install

Run the commands through `sudo`, and restart with `sudo systemctl restart iron-vault`. After a restart or package
upgrade, run `sudo iron-vault unlock` if the service is Locked. With [TPM unlock](tpm-unlock.md) set up, a host unlock
usually opens the vault instead.

## What can go wrong

- **`iron-vault: the service answered error 14 (unlock-denied): wrong passphrase`.** Type the vault passphrase, not
  the approval passphrase. After 5 wrong ones the cooldown starts.
- **`iron-vault: the Iron Vault service is not running: there is no admin socket at …`.** The service is stopped, or
  it was started with a different `XDG_RUNTIME_DIR`.
- **`503` with `policy invalid` after unlocking.** The published config failed its check. See
  [tamper detection and recovery](tamper-detection.md).
- **`lock` warns on stderr about the owner-lock file.** The service is Locked when `lock` warns, but if host unlock is
  set up, **a restart, crash or reboot may open the vault unattended**. Don't restart the service. While it's Locked,
  don't run `lock` again yet either: a Locked service refuses it and writes nothing. Development mode has no host
  unlock, so you can skip these steps there.

  **Before you start, run `status`.** The service may have restarted without you noticing. Unless `status` shows
  `service: locked`, **the vault may be open**: run `lock` as soon as the service is running, then go to step 4. Do
  that too whenever the service stops or restarts during these steps, even if `status` then shows `service: locked`.
  Whenever the service can't start, fix the startup error, but be ready to run `lock`: a start that works may open the
  vault.

  If your config [moves the log](../reference/log-operations.md#location-and-permissions), check both places for every
  record below, and compare their times. Each start writes `service.started` and any failed sweep to the
  [bootstrap destination](../reference/configuration.md#logging), but later records may be in the other log.

  To retry the write:

  1. Find `owner-lock file write failed` in the log and fix the cause. **Use only a record logged since the service last
     started (`service.started`) and since the vault was last opened.** Older records are out of date. If there's no
     newer one, run `status` again. If it shows `service: locked`, go to step 2. Otherwise, the vault may be open: run
     `lock` as soon as the service is running, then go to step 4. The record's `error_kind` is a clue: the state
     directory may not be writable, or the disk may be full.

     `already_exists` usually means that a leftover `.locked-by-owner.tmp` blocks the write. **While that file is
     there, the steps below can't write the owner-lock file.** A restart normally removes it, but **it may also open
     the vault, and the service may serve requests before you can run `lock`**. If you can't allow that, run `status`.
     If it shows `service: locked`, stop here and leave the service running. It stays Locked, but anything that
     restarts it, such as a crash, a package upgrade or a reboot, may still open the vault. If it doesn't show that,
     run `lock` as soon as the service is running, then go to step 4.

     Restart only for `already_exists`. For any other error, go to step 2 once you've fixed the cause. Before you
     restart, do the log check in step 2. Then check that the `already_exists` record is still newer than the last
     `service.started`. If it isn't, the service has already restarted, so don't restart it again. Whether you
     restarted it or it had already restarted, run `lock` as soon as the service is running, then go to step 4.
  2. Check the log since the last `service.started` for `stale temp sweep of the state directory failed`. If it's
     there, a leftover `.locked-by-owner.tmp` may be too. Fix that error before you go on or restart. The fix may not
     remove the file, so the write may still fail with `already_exists`.

     **The next step opens the vault.** If the service becomes Ready, it serves requests until you lock it. If you
     can't allow that, run `status`. If it shows `service: locked`, stop here and leave the service running. It stays
     Locked, but anything that restarts it, such as a crash, a package upgrade or a reboot, may still open the vault.
     If it doesn't show that, run `lock` as soon as the service is running, then go to step 4.
  3. Run `unlock`, then run `lock` straight away. Run `lock` even if `unlock` reports an error, because the vault is
     open after `unlocked-unavailable`. Don't stop after `unlock`: it never writes the owner-lock file, and it tries to
     remove one that's there.
  4. Check that `lock` prints `locked` with no warning about the owner-lock file. If it warns again, go back to step 1,
     because a restart may still open the vault. If `lock` fails, run `status`. Unless it shows `service: locked`, the
     vault may be open, so run `lock` again and repeat this step. If it does show that, look in the log for an
     `owner-lock file write failed` that's newer than both the last `service.started` and the last time you ran
     `unlock`. If there is one, go back to step 1. Otherwise, fix any error from `unlock` and go back to step 2.
- **`unlock` warns on stderr about the owner-lock file, or error `16` (`unlocked-unavailable`) mentions it.** The vault
  is open. If the file is still there, a protected or container service skips host unlock when it next starts, and goes
  to Locked. Development mode ignores the file, so there you can skip these steps. To retry the removal:

  1. Find `owner-lock file removal failed` in the log and fix the cause.
  2. Run `lock`. Requests are refused until the service is Ready again. If `lock` fails, run `status`. Unless it shows
     `service: locked`, run `lock` again. Don't go on until `lock` prints `locked` or `status` shows
     `service: locked`. Then:

     - **If you want the service to stay Locked, don't go to step 3: it opens the vault.** If you saw `lock` print
       `locked` with no warning about the owner-lock file, stop here. Otherwise, follow the steps for `lock` above.
     - If you want the vault open, go to step 3, even if `lock` warned.
  3. Run `unlock`. If you used `unlock --recovery`, this `unlock` needs the new vault passphrase. If `unlock` is
     refused, run `status`. If it shows `service: locked`, fix the error and repeat this step. If `unlock` or error
     `16` still mentions the file, go back to step 1.
- **`unlock` is refused with `memory-unprotected`** (protected or container install). The service could not lock its
  memory. The error says how to fix the limit, and [errors](../reference/errors.md#unlock) has more.

## Reference

- [Service states](../reference/states.md): Locked, Checking, Ready and Unavailable.
- [CLI](../reference/cli.md#iron-vault-lock): `lock`, `unlock` and `status`.
- Related: [check and store your recovery key](recovery-key.md).
