# Service states

The service is always in one of five states: Starting, Locked, Checking, Ready or Unavailable. The state decides what
the request listeners do with a request and which admin commands run. Only Ready serves requests; every other state
answers `503` with a short reason, so a caller can tell a locked vault from a broken one
([§15](../../../design/iron-vault-specification.md#15-service-states-and-errors)).

Terms follow the [glossary](../glossary.md). The [errors reference](errors.md) lists every refusal these states cause.

## The state diagram

```mermaid
stateDiagram-v2
    [*] --> Starting
    Starting --> Locked: interactive unlock required
    Starting --> Checking: TPM or host unlock succeeds and memory is locked
    Locked --> Checking: authorized unlock succeeds and memory is locked
    Checking --> Ready: storage and current approval verify
    Checking --> Unavailable: invalid policy or damaged shared state
    Ready --> Checking: explicit reload
    Ready --> Locked: explicit lock or configured key removal
    Unavailable --> Checking: authorized repair or committed transaction recovery
    Unavailable --> Locked: explicit lock
    Ready --> [*]: stop and clear memory
```

The diagram is the one in the specification. The table below says the same in words.

| From | To | When |
|---|---|---|
| Starting | Locked | The startup did not open the vault: every Development start, and a Protected or Container start with any [host unlock outcome](files.md#host-unlock-handoff) but `unlocked`. |
| Starting | Checking | A host unlock succeeded: in the Protected and Container profiles, the unlock handoff opened the vault at startup. On a protected install the host's handoff unit unseals that identity from the TPM ([TPM unlock](../installation/linux-install.md#tpm-unlock)). |
| Locked | Checking | `iron-vault unlock` or `iron-vault unlock --recovery` opened the vault. |
| Checking | Ready | The config check passed: storage and the current approval verify. |
| Checking | Unavailable | The config check failed: the policy is invalid, or shared state is damaged. |
| Ready | Checking | A reload (SIGHUP), a `config approve` about to commit, or a committed `replace`, `rm` or `login`. |
| Ready | Locked | `iron-vault lock`. Key removal (a YubiKey) comes in a later phase. |
| Unavailable | Checking | A config approval from `policy invalid`, or an authorized repair. |
| Unavailable | Locked | `iron-vault lock`. |
| Ready | stopped | The service stops and clears its memory. |

Any other move is refused, not performed. `status` can also print `stopped`, a marker for a service that has stopped
from Ready; it is not one of the five states.

## What each state means

| State | Vault identity in memory | Requests get | What to do |
|---|---|---|---|
| Starting | no | `503` `locked` | Wait; it lasts a moment. |
| Locked | no | `503` `locked` | `iron-vault unlock`, or `iron-vault unlock --recovery` if you forgot the vault passphrase. If there is no vault yet, or an `init`, `import` or `reset` is unfinished, run what `status` says. If a Protected or Container install's memory is `NOT protected`, [fix that first](errors.md#unlock). |
| Checking | yes | `503` `checking` | Wait for the check to finish. |
| Ready | yes | served | Nothing. |
| Unavailable | yes, but no policy or records | `503` `policy invalid` or `503` `recovery needed` | Read `status` and the log's `config.check-failed` or `config.activation-failed`. For `policy invalid`, approve a good config. |

When the service starts, it opens the request listeners that the published `config.toml` names, without verifying its
approval. Each time it becomes Ready, it first rebuilds them from the verified config. `lock`, a check and a failed
check leave them as they are. While the service is not Ready, they answer only `503` with the reason: they never
identify a caller, select a route or touch a credential. That way a caller sees why it is refused, instead of a refused
connection.

A listener that cannot be opened, whether provisional or approved, is left out and the others keep serving, so the
state does not change. `iron-vault status` lists it under `Listeners not open:` with a reason: `tls-key-mismatch`,
`tls-file-unreadable`, `tls-certificate-invalid`, `tls-key-unusable`, `address-in-use`, `plain-http-off-loopback`,
`socket-path`, `socket-activation-missing`, `socket-activation-mismatch` or `bind-refused`. The log names the path or
address. Fix the cause and approve a config again to open it; the entry drops off when the listener opens or the config
no longer names it.

The exception is a crash while the service rebuilds its listeners on the way to Ready. It closes every listener, so
callers get no `503`: their connections are refused, or get no answer on a port that systemd holds. `status` lists every
approved listener as `bind-refused`, and the service is Unavailable with `recovery needed`, where `config approve` is
refused. Find the log's `ERROR` record that says every request listener is closed:

- if it names sockets that systemd passed, restart the service, then run `iron-vault unlock` if it is Locked;
- otherwise, run `iron-vault lock`, then `iron-vault unlock`.

Unavailable has two reasons:

- **policy invalid**: the config or its approval did not verify, or a verified config would not activate. A hand edit
  of the published config is the usual cause ([Tamper detection and recovery](../cookbook/tamper-detection.md)).
  Approving a good config moves the service through Checking to Ready.
- **recovery needed**: the vault's shared state is damaged, a config file cannot be read, a committed change could not
  be finished, an approval's commit is uncertain, or a step of Checking crashed. Use the first of these that the log
  has for this failure:
    - `vault.shared-state-damaged` or `vault.state-dir-unreadable`: do what its `remediation` says.
    - The `ERROR` record that says every request listener is closed: follow the steps above.
    - `config.check-failed`: if its `failure` is `check_interrupted`, a step crashed. Otherwise fix what its `detail`
      names. Then restart the service, and run `iron-vault unlock` if it is Locked.
    - `config.activation-failed` with a `detail` that does not point to `config.check-failed`: the approval's commit is
      uncertain, for example because the task writing it crashed, and no `config.check-failed` was written. Restart the
      service, then run `iron-vault unlock` if it is Locked. The service recovers the version if it was committed.

A damaged credential record is not a state. Only the routes that use it answer `503`, and the rest keep working.
`status` lists it. The same goes for an OAuth account record that needs login or is unusable.

## Admin commands by state

`ping`, `status` and `caller-token` run in every state. `list` runs in every state too, but shows credentials only
when the vault is open. The rest run only where this table says; elsewhere they are refused with `wrong-state`, or for
`config approve` with `approval-unavailable`.

| Command | Starting | Locked | Checking | Ready | Unavailable |
|---|---|---|---|---|---|
| `unlock`, `unlock --recovery` | | yes | | | |
| `init`, `import` | | yes | | | |
| `recovery check` | | yes | | yes | |
| `reset` | | yes | | yes | yes |
| `lock` | | | | yes | yes |
| `config approve` | | | | yes | `policy invalid` only |
| `add`, `replace`, `rm`, `export`, `login` | | | | yes | |
| `recipient list`, `recipient add`, `recipient remove` | | | | yes | |
| `approver list`, `approver add`, `approver remove` | | | | yes | |
| `forget-machine` | | | | yes | |
| reload (SIGHUP) | | | | yes | |

A SIGHUP in any state but Ready is ignored, so a reload is never a way out of Unavailable.

## `status`

`iron-vault status` prints one field per line, in a fixed order. It changes nothing, holds no secret, and works in
every state. It exits `0` when the service is Ready and `4` otherwise, so a script can wait on it.

```text
service: ready
profile: development — no isolation from malware running as alice
vault: unlocked
vault id: 2a682de7-b14d-4900-9ea9-0c968e1a6589
approval committed: 4
approval highest reserved: 4
memory protection: NOT protected, swap protection unavailable (RLIMIT_MEMLOCK soft limit is 8315834368 bytes, not unlimited)
recovery last checked: 2026-11-06 (1 day ago)
credential httpbin_key: healthy
credential venice_chat: healthy
listener loopback: http://127.0.0.1:7878
```

| Field | Values | Meaning |
|---|---|---|
| `service` | `starting`, `locked`, `checking`, `ready`, `unavailable`, `stopped` | The service state. |
| `reason` | `policy invalid`, `recovery needed` | Only when the service is `unavailable`: why. |
| `profile` | `protected`, `container`, `development — no isolation from malware running as <user>` | The deployment profile, fixed when the binary was built ([below](#development-mode-and-a-protected-install)). |
| `vault` | `locked`, `unlocked`, `not initialized (run iron-vault init)`, `initialization unfinished (run iron-vault init again)`, `import unfinished (run iron-vault import again)`, `reset unfinished (run iron-vault reset again)` | Whether a vault exists and is open. `unlocked` means Ready. Unavailable shows `locked`: a failed check closes the vault's records, though the service keeps the vault identity. |
| `vault id` | a UUID, or `unknown` | The vault's ID. Unknown while no vault is open. |
| `approval committed` | a number, `none`, or `unknown while the vault is locked` | The approval version of the active config. |
| `approval highest reserved` | a number, or `unknown while the vault is locked` | The highest version ever reserved. Higher than the committed version after an approval that failed once it had reserved one. |
| `memory protection` | `locked against swap`, `NOT protected, swap protection unavailable (<why>)` | Whether the service's memory is kept out of swap. Only `locked against swap` means it is. |
| `host unlock` | `unlocked`, `absent`, `unseal_failed`, `owner_locked`, `refused` | How the startup host unlock came out; the line is absent in the development profile, which tries none. `unseal_failed` means there was no handoff and the host's handoff unit had failed, as when the TPM can't unseal the key after a firmware `dbx` or KEK update. That start left the service Locked; a passphrase `unlock`, `unlock --recovery` or a later start whose host unlock succeeds can open an initialized vault. |
| `recovery last checked` | see below | When `recovery check` last proved the recovery key opens this vault. |
| `credential <name>` | `healthy`, or `damaged (<damage>); unavailable routes: <routes>`, or `needs login (<cause>); unavailable routes: <routes>`, or `unusable (<cause>); unavailable routes: <routes>` | One line per credential, in name order. The damage is `missing`, `substituted` or `unreadable`. A needs-login cause is `refused` or `uncertain`. An unusable OAuth account record loaded but cannot serve: its cause is `client missing`, `client damaged`, `not a client record` (the record it names as its client is another kind), or `origin outside resource hosts` (it may reach a host its client's provider definition does not list). |
| `credentials` | `none`, `unknown while the vault is locked` | Printed instead of the credential lines when there are none, or they are unknown. |
| `route <name>` | `unavailable (pinned CA unavailable)` | One line per route that cannot serve for a reason of its own. |
| `listener <name>` | `http://<address>`, `https://<address>`, `unix:<path>`, or `address unknown` | One line per open request listener, in name order, in every state ([below](#which-address-a-caller-uses)). |
| `listeners` | `none open` | Printed instead of the listener lines when no request listener is open. |
| `Listeners not open:` | then one line per listener, `  <name>: <what failed> (<reason>)` | Printed only when a listener failed to open; the reasons are listed [above](#what-each-state-means). |

The vault ID, the approval versions and the credentials are sealed with the vault identity, so they are unknown in
Starting, Locked and Unavailable, and `status` prints them as unknown.

### Which address a caller uses

Each `listener` line shows where its open socket is bound and whether it uses TLS now, not what the config says. A
listener is never both on a `listener` line and under `Listeners not open:`. Before the service is first Ready, the
lines show the listeners opened from the published `config.toml`, whose approval is not verified yet. If `status` runs
while the service rebuilds its listeners, it waits for the rebuild to finish.

An open listener does not mean that a request succeeds: only a Ready service routes requests, as the `service` line
shows. It also does not mean that a caller can reach it: a firewall can block the address, and a Unix socket's file can
be missing or replaced.

- **A wildcard address.** `0.0.0.0` or `[::]` means all of the machine's addresses, so it is not one to connect to. Use
  an address or name of this machine that the caller can reach, with the port shown.
- **`https`.** The line shows the address, not a host name. Use a host name that is in the listener's certificate, or
  the address if the certificate includes it, with the port shown. The caller must trust the certificate's issuer.
- **`unix:`.** This is the path of a Unix socket, not a URL that every HTTP client accepts. With `curl`, pass the path
  to `--unix-socket`. Control characters and non-ASCII characters in the path are escaped.
- **`address unknown`.** The listener is open, but the service could not read where its socket is bound, or could not
  show it.

The line has no route prefix: add the route's [`prefix`](configuration.md#prefix) yourself.

`recovery last checked` takes one of these forms:

| Form | Meaning |
|---|---|
| `2027-02-01 (37 days ago)` | The UTC date of the last good check, and the days since. `today` and `1 day ago` for zero and one. |
| `never (reminders counting since 2026-11-06)` | No check yet; reminders count from that date. |
| `unknown (the vault is not initialized)` | There is no vault. |
| `unknown (no check record yet)` | `recovery.toml` does not exist. |
| `unknown (the check record is unusable (<error kind>))` | `recovery.toml` could not be read. |

Any of these ends in `, overdue` inside the parentheses when a recovery reminder is due. Run `iron-vault recovery
check`: see [Check and store your recovery key](../cookbook/recovery-key.md).

## Development mode and a protected install

The deployment profile is fixed at build time, never by config or flag, so a packaged binary cannot be switched into
development mode. Each profile is named in `status`, in `ping`, and as `deployment_profile` in every log record.

| | Protected | Development | Container |
|---|---|---|---|
| Built with | no feature (the `.deb`) | `--features dev-mode` | `--features container` |
| Runs as | the `iron-vault` system account | you | the `iron-vault` account in the image |
| Admin principals | root, so you use `sudo` | you | root only |
| Unlock at startup | when the [host unlock handoff](files.md#host-unlock-handoff) opens the vault; otherwise the service goes to Locked, for `unlock` or `unlock --recovery` | none: starts Locked | as protected |
| Memory not locked against swap | goes to Locked: once their earlier checks pass, `unlock`, `unlock --recovery`, `init` and `import` are refused with `memory-unprotected` | unlocks anyway; `status` says `NOT protected` | as protected |
| Callers | peer account, token or listener | token or listener only: a peer caller may never be the service's own account, and in development that is you | see [docker-compose.md](../../../design/docker-compose.md) |
| TCP listeners | from systemd socket units | bound by the service | bound by the service |
| Files | [system paths](files.md#protected-install) | [your XDG directories](files.md#development-mode) | the protected paths, inside the container |
| Isolation from malware running as you | yes | **none** | from the host's ordinary accounts, not from whoever controls Docker |

Development mode relaxes nothing else: callers still authenticate, routes are still checked, TLS is still verified,
responses are still scrubbed, the vault is still encrypted and configs still need approval. It refuses to run as root.

A protected install's memory rule is why it can sit in Locked with nothing wrong in its config: the service has not
failed, so systemd does not restart it. Fix the limit (`LimitMEMLOCK=infinity` on the unit), restart the service and
unlock. After a restart or upgrade the service goes to Locked and needs an unlock, unless a host unlock opens the vault.
