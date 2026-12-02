# OAuth login and refresh

This document decides how Iron Vault signs a provider account in and keeps a fresh access token for it, so that a
caller reaches an OAuth-protected API at a base URL with a placeholder, as it does with a static key
([future spec §1](future-specifications.md#1-v1-oauth-login-and-refresh)). It covers who does what, the four
processes (client enrollment, login, refresh, removal), provider definitions, what the records hold, how
the request path gets a token without blocking on a passphrase, how rotation survives a crash, the failures and their
answers, the audit events, the threats and the release checks.

The first user is Naomi's back office, which calls Gmail and Google Calendar as Naomi's own Workspace user (Naomi's
EP-MVP1-6). Providers are data, not code: a provider definition file names the endpoints and picks from a few
mechanisms. Iron Vault ships definitions for Google and GitHub App. GitHub App is there because its refresh tokens
rotate, which exercises the rotation transaction against a real provider.

This document introduces nine terms, defined in the [glossary](glossary.md): *Provider definition*, *OAuth client
record*, *OAuth account record*, *Verified account*, *Paste-back login*, *Refresh marker*, *Token slot*, *Provider
request* and *Needs login*.

## Owner decisions (2026-11-24)

1. **Paste-back login.** Google's device authorization flow allows only `openid`, `email`, `profile`, `drive.file`,
   `drive.appdata` and two YouTube scopes, so it can't carry Gmail or Calendar ([Google: allowed
   scopes](https://developers.google.com/identity/protocols/oauth2/limited-input-device#allowedscopes)). The Compose
   profile publishes no ports ([docker-compose.md](docker-compose.md)), so no browser can reach a redirect
   listener inside the service. The owner instead pastes back the loopback address the browser was sent to; the
   service checks it and redeems the code with its own PKCE verifier. This amends future spec §1.1, which had the
   service own a redirect listener.
2. **No passphrase for refresh, ever, and none for signing the same account in again.** A refresh, rotated or not,
   asks for nothing: the service seals records to the vault public key and MACs the manifest with a key from the
   in-memory vault identity ([storage-formats.md](storage-formats.md#macd-file-frame)), so it writes while Ready. A
   first login, and a login again to the same verified account, need no owner presence. Moving a record to another
   account or client, or widening its scopes or origins, needs owner presence. The route that names the record is
   approved with `config approve` as any route is. This amends spec §6 and §16, which asked for owner presence before
   any login over an existing record.
3. **The rotation transaction is built now** ([future spec
   §1.3](future-specifications.md#13-refresh-token-rotation-and-crash-recovery)),
   and the shipped GitHub App definition exercises it.
4. **Revocation is in v1**, best effort: `rm`, and a login that abandons a grant, revoke the old refresh token at the
   provider. A failed revocation is reported and audited and never fails the command.
5. **Providers are data** (owner, revised 2026-11-24). A provider definition file names the endpoints and picks from
   a few compiled-in mechanisms, so adding a provider needs no code. Enrollment seals the definition into the OAuth
   client record, so no later config or file edit can send an existing secret to another endpoint. This replaces a
   first draft that compiled each provider in.

## Who does what

| Party | Does | Never |
|---|---|---|
| **Owner** (or the support person installing Naomi) | Creates the provider app: for Google, an Internal consent screen and a Desktop client in the business's own Cloud project; for GitHub, a GitHub App with expiring user tokens. Picks a shipped provider definition or writes one. Enrolls the client (`add --kind oauth-client`). Runs `login` and consents in a browser. Writes the route and approves the config. Signs in again when a credential needs login. | Holds an access or refresh token |
| **CLI** | Sends the `login` request, shows the consent URL, reads the pasted address, shows the verified account and the outcome | Receives a verifier, refresh token, access token or client secret in any admin response |
| **Service** | Makes the PKCE verifier and state; redeems the code; verifies the account; writes the records; caches access tokens; refreshes, with the rotation transaction where the provider rotates; marks a credential needs-login; revokes; injects the token into the route's slot; scrubs responses; writes audit events; reports standings | Sends a provider request to a URL its client record's definition doesn't name; replays a caller's request |
| **Caller** (Naomi) | Calls the base URL with a placeholder. On `503` (body `service unavailable`, the same for every cause, per [errors](../book/src/reference/errors.md)), tells support, who find the cause in `status` and the audit log. On an upstream `401`, may send its own request once more: the provider refused it before acting on it, and the service has dropped the token it used. Keeps its own content rules, such as mail only to owners. | Holds OAuth code, a client secret or a token |
| **Provider** | Shows consent, issues, refreshes and revokes tokens | |

## Provider definitions

A **provider definition** describes one OAuth provider as data, in a TOML file:
- its endpoints and what it adds to the consent URL;
- how it proves the account;
- whether it rotates refresh tokens;
- how the client authenticates, and how a grant is revoked;
- the resource hosts an account's origins may name;
- its timing.

Enrolling a client reads the definition once and seals it into the OAuth client record ([Client
enrollment](#client-enrollment)). After that, neither a config edit nor a later edit to the file can move an existing
secret to another endpoint, just as a static key's permitted origins live in its record. Adding a provider needs no
code. Rust: `ProviderDefinition` in `iron-vault-policy`.

| Field | Meaning |
|---|---|
| `authorize` | Authorization endpoint |
| `token` | Token endpoint |
| `redirect` | Loopback redirect, exactly `http://127.0.0.1:<port>/`; default `http://127.0.0.1:42213/` |
| `authorize_params` | Fixed extra consent-URL parameters, such as Google's `access_type = "offline"`; never one the service sets |
| `scopes` | `required` (login needs a `--scope`), `optional`, or `none` (`--scope` refused: a GitHub App's permissions are set on the app) |
| `add_scopes` | Scopes every login requests, such as `["openid", "email"]` |
| `account` | How login proves the account: one of the account mechanisms below |
| `rotation` | `never` or `always` |
| `client_auth` | `client_secret_post` or `client_secret_basic` |
| `revoke` | `{ style = "rfc7009", url = "…" }` or `{ style = "none" }` |
| `resource_hosts` | Host patterns an account record's origins must match: a DNS name, or `*.` followed by a DNS name (see Resource hosts below) |
| `min_retry_seconds` | The minimum interval between the starts of two refresh attempts, whatever the first one's outcome; default 60 for `never`, 300 for `always` |
| `refresh_margin_seconds` | How long before expiry a refresh starts; default 300, from 30 to 1800 (see Timing below) |

Enrollment refuses a definition with an unknown field or mechanism, or with any of these:
- an endpoint that isn't HTTPS, or has user info, a query or a fragment;
- a `redirect` other than `http://127.0.0.1:<port>/`: scheme `http`, the IPv4 loopback literal, an explicit port from
  1 to 65535, path `/`, and no user info, query or fragment. Nothing listens there, and the owner pastes the address
  back, so a name that DNS could resolve elsewhere, or a path or query, would only add places for a code to leak;
- an `authorize_params` key that the service sets itself (`response_type`, `client_id`, `redirect_uri`, `scope`,
  `state`, `code_challenge` or `code_challenge_method`), compared ignoring ASCII case, so a definition can't replace
  the state, the PKCE challenge or the redirect;
- a `resource_hosts` pattern that breaks the rules below;
- a `refresh_margin_seconds` below 30 or above 1800.

**Resource hosts.** A pattern is a lowercase DNS name, which matches only that host, or `*.` followed by a DNS name. The
`*` is the whole leftmost label and matches exactly one label, as in a TLS certificate: `*.example.com` matches
`api.example.com`, but neither `example.com` nor `a.b.example.com`. A name that is a public suffix, whether bare or
after `*.`, is refused, since its subdomains belong to many owners: `com`, `co.uk`, `github.io` and `googleapis.com` are
all on the [Public Suffix List](https://publicsuffix.org/), counting its private section. The service checks against a
copy of the list built into it by the [`psl`](https://crates.io/crates/psl) crate, which compiles both sections into the
binary. That crate's releases follow the list, so it is bumped to its latest version before each release. The check runs
at enrollment only, so a sealed definition doesn't change meaning when the list does.

A wildcard is also refused if a wildcard rule on the list makes the names it matches public suffixes. The rule
`*.compute.amazonaws.com` makes `x.compute.amazonaws.com` a public suffix but not `compute.amazonaws.com`, so checking
only the name after `*.` would miss it. The service checks one sample name below the parent, with a first label that no
rule names, so a rule for one particular name below the parent doesn't change the result. `*.amazonaws.com` is accepted
although it matches the public suffix `us-east-1.amazonaws.com`, and `*.kawasaki.jp` is refused although an exception
rule keeps `city.kawasaki.jp` from being a public suffix.

The mechanisms are code, and there are few of them:

| Mechanism | Values |
|---|---|
| Account | `{ style = "id_token", issuers = […] }`: the token response's OpenID Connect `id_token` ([Login](#login) step 5). `{ style = "userinfo", url = "…", subject = "<field>", display = "<field>" }`: one GET with the new access token, where `subject` and `display` name top-level fields of the JSON answer and the issuer is the URL's origin. |
| Rotation | `never`: a refresh writes nothing, unless the response carries a refresh token. `always`: every refresh runs the [rotation transaction](#rotating-refresh). A provider that rotates only sometimes is `always`. |
| Client authentication | `client_secret_post`: in the form body. `client_secret_basic`: HTTP Basic. |
| Revocation | `rfc7009`: `POST` the token to the URL ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)). `none`: the service tells the owner to revoke at the provider. |

A wrong `rotation` fails closed. Suppose a provider that rotates is declared `never`:
1. A refresh retires the old token at the provider.
2. The service stores the new token without the marker.
3. A crash between those two steps leaves the old token on disk.
4. The provider refuses the old token, so the record needs login.

No token goes anywhere it shouldn't.

Every flow is authorization code with PKCE (`S256`). Every provider request sends `Accept: application/json` and
`User-Agent: iron-vault`. Lifetimes come from each response's `expires_in`.

In a token or revocation answer that is valid JSON, a string `error` wins: the answer is a refusal, whatever its HTTP
status (below 500, since a 5xx answer's body is never read), because GitHub answers some errors with HTTP 200. It wins
even beside a wrongly typed or repeated field, or an escaped token. It doesn't win when the body is over 16 KiB, isn't
an object or repeats `error`, or when `error` or a top-level field's name holds a lone surrogate escape (such as
`\ud800`).

A `2xx` revocation answer also fails ([Removal](#removal)) when its whole body is one JSON object in UTF-8, at most
16 KiB, with a top-level `error` of any type but null. That includes a repeated `error`, if at least one isn't null, and
an `error` that holds a lone surrogate escape or is beside one. Only a body whose first byte, after one UTF-8 byte order
mark and any whitespace, is `{` is searched. If such a body isn't one JSON object in UTF-8, the answer fails as
`unparseable`, since an `error` may be hidden in it. Any other body, such as plain text, HTML, a form-encoded or
compressed body, or JSON that isn't an object, has no `error` field, whatever it says.

**Timing.** The refresh margin is how much lifetime a token must have left to be used without a refresh. It is
`refresh_margin_seconds` for `never`, capped at half the lifetime so a provider whose tokens live shorter than the
margin doesn't refresh on every request. For `always` it is the larger of `refresh_margin_seconds` and half the
lifetime, so a long admin prompt can't starve a rotating refresh of the service-wide lock ([Rotating
refresh](#rotating-refresh)). The margin covers clock and network uncertainty: under 30 seconds can't cover a slow token
request, and over 1800 would refresh Google's one-hour token before half its life has passed.

### Shipped definitions

The repository's `providers/` directory holds the definitions Iron Vault ships, built into the CLI so a Compose
deployment needs no extra file. Each one is tested in CI against a mock provider and checked once by hand against the
real provider ([Release checks](#release-checks)). `--provider google` names a shipped definition; `--provider
./acme.toml` reads a file.

```toml
# providers/google.toml
authorize = "https://accounts.google.com/o/oauth2/v2/auth"
token = "https://oauth2.googleapis.com/token"
authorize_params = { access_type = "offline", prompt = "consent" }
scopes = "required"
add_scopes = ["openid", "email"]
account = { style = "id_token", issuers = ["https://accounts.google.com", "accounts.google.com"] }
rotation = "never"
client_auth = "client_secret_post"
revoke = { style = "rfc7009", url = "https://oauth2.googleapis.com/revoke" }
resource_hosts = ["gmail.googleapis.com", "www.googleapis.com"]
```

```toml
# providers/github-app.toml
authorize = "https://github.com/login/oauth/authorize"
token = "https://github.com/login/oauth/access_token"
scopes = "none"
account = { style = "userinfo", url = "https://api.github.com/user", subject = "id", display = "login" }
rotation = "always"
client_auth = "client_secret_post"
revoke = { style = "none" }
resource_hosts = ["api.github.com"]
```

GitHub's revocation call (`DELETE /applications/{client_id}/grant` with Basic client credentials and a JSON body) isn't
RFC 7009, so the GitHub App definition says `none`, and the owner revokes under GitHub's Settings → Applications. Today
GitHub sends an 8-hour access token and a 6-month refresh token; Google sends a 1-hour access token.

**Redirect.** Both shipped definitions use `http://127.0.0.1:42213/`. Nothing listens there: the browser shows a
connection error, and its address bar holds the code and state the owner pastes back. Google accepts any loopback port
for a Desktop client. GitHub's flexible loopback port is documented for OAuth Apps but not for GitHub Apps, so the
GitHub App's callback URL is registered as exactly this address. If some program on the owner's machine does listen on
that port, it sees a code it can't redeem ([Threats](#threats)).

**Google setup.** In a Workspace, use the **Internal** user type: Google gives a refresh token that expires after seven
days only to an External app in Testing
([Google: refresh token expiration](https://developers.google.com/identity/protocols/oauth2#expiration)). Gmail
scopes are revoked when the user changes their password. A token unused for six months expires, which a working route
never reaches. There are at most 100 live refresh tokens per account per client; a new login past that silently
retires the oldest, which is one more reason to refuse two records for one client and account. `googleapis.com` is a
public suffix, so the shipped definition names Gmail's host and `www.googleapis.com`, which Calendar uses; another
Google API host needs a definition that names it.

## Records

Two new kinds of credential record, both in the vault like any other record.

**OAuth client record** (kind `oauth_client`): one provider app's client ID and client secret, and its provider
definition, sealed at enrollment. Its permitted origins are the origins of the definition's endpoints, set by the
service. No route may name it: `CredentialKind::OAuthClient` fills no slot, so activation refuses such a route. It
is the "client-credential reference" of spec §6, kept in its own record so the secret is never in config and several
accounts can share one app. Nothing writes a client record after enrollment: the vault refuses every update in place of
one, even an unchanged one. Checking only its permitted origins would let a definition with the same endpoints but
wider `resource_hosts`, other mechanisms or other params replace the sealed one, and login and config check would then
accept account origins the owner never enrolled. A new client secret or definition is a new client record ([Client
enrollment](#client-enrollment)).

**OAuth account record** (kind `oauth_refresh`): one signed-in account. It holds:

- the refresh token;
- the client record's record ID (never its name, so a name can't be rebound to another app);
- the granted scopes, as the provider reported them;
- the permitted origins: the resource hosts the access token may be sent to, given at login and matching the client
  record's `resource_hosts`;
- the **verified account**: the provider's issuer, the account's subject identifier (Google `sub`, GitHub numeric
  `id`), and a display name (Google `email`, GitHub `login`);
- the **refresh marker**, set only while a rotating refresh is in flight ([Rotating refresh](#rotating-refresh)).

The access token is never in a record. Only `login` creates or replaces an account record: `add` and `replace`
refuse kind `oauth_refresh`. `replace` also refuses a name that holds an account record that loaded, whether it is
healthy, needs login or is unusable: only `login` and `rm` hand back the grant they abandon, so a `replace` would drop
the refresh token without revoking it. A damaged account record did not load at the last config check, so `replace` may
still repair it ([credential-commands.md](credential-commands.md#vault-change-check)).

**Updates in place.** A refresh stores a new refresh token or sets or clears the refresh marker by writing the account
record again under its own record ID, with no owner present ([Rotating refresh](#rotating-refresh)). The vault allows
such an update in place for an OAuth account record only, and only of those two fields. It refuses every other kind
before it touches a file: a static key or Basic credential changes only through `replace`, which needs the approval
passphrase, and a client record is sealed at enrollment, as above. Refusing by an allow-list, not by naming the client
kind, keeps a kind added later from being written unattended until its own rule says it may be.

**Payload version 2.** Both kinds need fields version 1 doesn't have, so the record payload moves to version 2 for
every kind, and the reader refuses version 1. No release upgrades a vault written by 0.6.0-alpha automatically: its
owner runs `replace` for each credential ([storage-formats.md § Versions](storage-formats.md#versions)). The byte
layout is in [storage-formats.md § Record payload v2](storage-formats.md#record-payload-v2), under the same
rules as version 1: one encoding per record, decoding refuses anything that isn't that encoding, and errors never
name a secret byte.

**Record file names carry the digest.** Record files were first named `record-<record id>.age`. A rotation must replace an
account record's refresh token and keep its record ID, so that its routes and token slot stay with it. Rewriting
`record-<id>.age` in place would overwrite the live file before the manifest commit, and a crash between the two
would leave a digest mismatch, read as a substituted record. Record files are therefore named
`record-<record id>-<first 8 bytes of the manifest digest, hex>.age`. A write makes the new file under its new name,
commits the manifest, then removes the old file, as `replace` does now. The manifest format doesn't change, since
each entry already holds the ID and the digest. Migration bundles carry the same names.

## Client enrollment

```sh
sudo iron-vault add google_client --kind oauth-client --provider google
sudo iron-vault add acme_client --kind oauth-client --provider ./acme.toml
```

The CLI sends the definition, shipped or read from the file, with the request. The service validates it and shows a
summary of all that the record will seal: every endpoint, the redirect, the `authorize_params`, the mechanisms, the
resource hosts and the timing. It then prompts for the client ID and then the client secret, with echo off for the
secret. It seals all of it into the record. Like `add`, it needs no owner presence: a client record on its own reaches
nothing, and an account record can move to another client only with presence. `rm` and `replace` of a client record that
an account record still references are refused; to change a client secret or a definition, enroll a new client record
and sign each account in again with it.

## Login

```sh
sudo iron-vault login google_naomi --client google_client \
    --scope https://www.googleapis.com/auth/gmail.send \
    --scope https://www.googleapis.com/auth/calendar.events \
    --scope https://www.googleapis.com/auth/calendar.freebusy \
    --origin gmail.googleapis.com --origin www.googleapis.com \
    --account naomi@example.com
```

`--account` is the account the owner means to sign in: Google's email, or GitHub's login. Login is one admin exchange.

```mermaid
sequenceDiagram
    participant O as Owner and browser
    participant C as CLI
    participant S as Service
    participant P as Provider
    C ->> S: login request (name, client, scopes, origins, account)
    S ->> S: check state, records, definition, scopes, origins; make verifier, challenge, state
    S -->> C: notice: consent URL
    C -->> O: shows the URL
    O ->> P: consents
    P -->> O: redirect to http://127.0.0.1:42213/?code=..&state=.. (nothing listens)
    S -->> C: prompt: paste the address
    O ->> C: pastes the address
    C ->> S: owner input
    S ->> S: state must match; no error parameter
    S -->> C: notice: exchanging the code
    S ->> P: token request (code, verifier, client secret)
    P -->> S: refresh token, access token, id_token or none
    S ->> P: userinfo style only: GET the account endpoint
    S ->> S: verify the account; check granted scopes; presence if needed
    S ->> S: write the record; config check
    S -->> C: success: verified account, granted scopes
```

1. **Checks before any prompt.** The vault is Ready. The client record exists, is healthy and is a client record. Scopes
   are given unless the definition says `none`, and required if it says `required`. Each origin is HTTPS and matches
   the definition's `resource_hosts`. If the name is taken, it must be an account record. It may name another client,
   which then needs owner presence at step 6.
2. **Consent URL.** The service makes a 32-byte verifier and a 32-byte state from the OS random source, and keeps both
   in the exchange only. A notice carries the URL: client ID, redirect, scopes (plus `add_scopes`), challenge,
   state and `authorize_params`.
3. **Paste.** The prompt waits for the address under the [prompt deadline](admin-protocol.md#prompt-kind-2). The
   service parses it as a URL, requires the redirect's scheme, host, port and path, and exactly one `state` and one
   `code`, or an `error`. A state that doesn't match ends the exchange; there is no second try.
4. **Redemption.** A notice ("exchanging the code") goes out first, so the CLI's read timeout starts again. The
   service sends one [provider request](#provider-requests) to the token endpoint. It sends nothing if the name no
   longer holds the account record it held at step 1, by record ID, or is no longer free. A refresh keeps the record ID.
5. **Verifying the account.**
   - `id_token`: the response must carry an `id_token`. The service decodes its claims and checks `iss` is in
     `issuers`, `aud` is the client ID, `exp` is in the future by the wall clock, and `email_verified` is true. The
     subject is `sub` and the display name is `email`. It doesn't check the token's signature: the token came straight
     from the token endpoint over verified TLS, which OpenID Connect accepts in place of the signature
     ([OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation), item 6).
     The claims are never taken from anywhere else.
   - `userinfo`: one provider request to the definition's URL with the new access token. The subject and display name
     are the named top-level fields. A subject may be a string, or a whole number from 0 to 2^64 - 1 written in digits
     only, which is kept as its decimal string. Any other number is refused.
   - The display name must equal `--account`, ignoring ASCII case. A mismatch ends the exchange.
   - The granted scopes (the response's `scope` field, when present) must include every requested scope; Google lets the
     user untick some. Missing scopes end the exchange.
   - Step 7 says what happens to the new grant of an exchange that ends here.
6. **Writing.**
   - A new name: a new account record, as `add` writes one.
   - An existing record, same verified account (issuer and subject), same client, no new scopes or origins: the
     record is replaced with no owner presence. Signing the same account in again can't hand anything to anyone else.
   - An existing record and a different account, a different client, an added scope or an added origin: the service
     shows a summary of the change (old and new account and client, added scopes, added origins) and asks for
     [owner presence](credential-commands.md#owner-presence). Presence comes after verification because the account
     isn't known before. If presence fails, the exchange ends and the record is left as it was.
   - Either way, a login whose verified account and client already belong to another account record is refused.
   - Either way, the client record must still be the one read at step 4. No account record names it until the login
     writes, so an `rm` can remove it while the provider answers, and an account record without its client record could
     never refresh. Under the service-wide lock, before the summary of a login over a record and again on the vault the
     write goes through, the service checks that the vault holds a client record under the client's name with the same
     record ID, and that it loads. If not, nothing is written and the exchange ends with `client-invalid`, telling the
     owner to run `login` again with an enrolled client. The new grant is then abandoned (step 7), but without its client
     record no revocation request can be sent, so a notice tells the owner to revoke it at the provider.
7. **Revocation.** A provider may revoke the whole grant when it revokes one token, so the service never revokes a
   grant that a record still uses.
   - The old grant is revoked when the login abandons it: a different account or a different client. A login again
     to the same account and client doesn't revoke it, since that could take the new token with it.
   - A login that ends after redemption revokes its new grant only when the account was verified (its issuer and subject
     are known) and no account record holds that verified account with that client. Otherwise it drops the new tokens
     unrevoked: they may belong to the grant an existing record's refresh token is part of. This covers a login again to
     the same account that ends on missing scopes or refused presence, and a login refused because another record holds
     the account.
   - Where it would revoke, a definition with `revoke = { style = "none" }` gets a notice telling the owner to revoke
     at the provider instead. Google documents revocation per token; whether it ends the grant is *to verify*
     ([Release checks](#release-checks)).
8. **Settling.** A config check runs, as after `replace`, so routes naming the record serve with it, and the old
   record's token slot goes.

The success response carries the verified display name, the issuer and the granted scopes; never a token.

## Refresh

A refresh happens on the request path, unattended, when a request on a route that names an account record finds no
usable access token. It asks for nothing.

### Where the token lives

A **token slot** holds one account record's working state in service memory: the access token and the `Instant` it
expires, a generation number, a rotated refresh token newer than the one in the serving snapshot's copy of the record,
whether the access token is held back until that refresh token is stored, the needs-login cause if any, and when the
last refresh attempt started. Token slots are owned by the service context,
keyed by record ID, and handed to each serving snapshot behind an `Arc`, so a reload doesn't lose them. Each slot sits
behind a `tokio::sync::Mutex`, which makes refresh single-flight: requests that find a refresh running wait for its
result in order. The rotated refresh token is set only under that mutex but sits under a short mutex of its own, never
held across an await, so a write that abandons the record's grant copies it without waiting for a refresh
([Removal](#removal)). A new snapshot keeps only the slots of its own healthy account records. `lock`, a failed config check,
Unavailable, `stop` and a dropped service context clear all slots; the snapshot dropping is not enough, since the slots
outlive it.

### Request path

The request pipeline splits around the one step that may wait:

1. **Admit** (synchronous, as today): identify the caller, authorize the route, sanitize headers, charge the rate
   limit and look the record up. A request refused here never causes a refresh.
2. **Acquire** (asynchronous, only for an account record): take the slot. A held-back access token is never used:
   the request goes to the rotating transaction, whose step 2 retries the completion write. Otherwise a token with
   more than the refresh margin left is used, and failing that one refresh runs, unless the last attempt started
   within the minimum retry interval, in which case a still-valid token is used and an expired one gets `503`.
3. **Build** (synchronous, as today): resolve the access token into the slot, assemble, run the final check. The
   account record resolves only a token from its own slot.

An account record fills a header slot only; `slot = { header = "Authorization", format = "Bearer {}" }` is the usual
one.

### Non-rotating refresh

For `rotation = "never"` (Google): one provider request, `grant_type=refresh_token` with the client ID and secret. The
access token and its expiry go into the slot. Nothing is written to disk and no lock is taken. If a response does carry
a refresh token, the service stores it with the rotating write below, without the marker: the provider hasn't retired
the old one, so there is nothing to lose before it's stored.

### Rotating refresh

For `rotation = "always"` (GitHub App), the transaction of [future spec
§1.3](future-specifications.md#13-refresh-token-rotation-and-crash-recovery):

```mermaid
sequenceDiagram
    participant R as Waiting requests
    participant S as Token slot
    participant V as Vault
    participant P as Token endpoint
    R ->> S: need a token
    S ->> S: try the service-wide lock
    S ->> V: write the record with the refresh marker set
    S ->> P: one refresh request
    P -->> S: access token, new refresh token
    S ->> V: write the record with the new refresh token, marker cleared
    S -->> R: publish the access token
```

1. Try the service-wide lock without waiting. If an admin command holds it (`config approve` and `export` can hold it
   for minutes), use the current token if it is still valid and not held back, else answer `503` with
   `token_unavailable`. Starting at half the token's lifetime leaves hours for the lock to come free. The lock is held
   from here until the transaction's last write ends: step 4's, or the one that clears the marker after an undelivered
   request ([Failures](#failures)).
2. If the slot holds a refresh token that no write has stored yet, retry the completion write instead and stop here
   ([A failed completion write](#rotating-refresh), below). Otherwise write the record with the refresh marker set,
   keeping its record ID, through the digest-named write. No refresh request goes out until this write succeeds.
3. Send one refresh request. Never send it twice.
4. On success, write the record with the new refresh token and the marker cleared, then put the access token and the
   new refresh token in the slot. Only then do waiting requests get the token.
5. On failure, see [Failures](#failures).

Each write opens a fresh vault with the identity the service was unlocked with, as `add` does, so the serving
snapshot's vault never changes under the requests reading it. The write runs on the blocking pool and keeps the lock
until it ends, even if the request that started it goes away.

**A failed completion write.** Once the provider has answered, it may have retired the old refresh token, so the new
one lives only in the slot until a write stores it. The slot keeps the new refresh token and the new access token, but
holds the access token back: routes naming the record answer `503` with `token_unavailable`, because the access token
is published only after durable completion ([future spec
§1.3](future-specifications.md#13-refresh-token-rotation-and-crash-recovery) step 5). The next request to acquire the
slot, with the service-wide lock free, retries the completion write and sends no provider request. The minimum retry
interval doesn't apply, since it spaces provider requests; requests waiting on the slot share one write's outcome. When
the write succeeds, the access token is published, or, if it has expired by then, an ordinary refresh follows with the
stored token. The old refresh token is never sent again.

**Which refresh token each write carries.** After a successful rotation the serving snapshot's copy of the record holds
a retired refresh token, and only the slot holds the current one. So every write in the transaction that doesn't store
a new refresh token carries the one step 3 sends: the slot's refresh token if it holds one, else the record's. That
covers the marker write, the write that clears the marker after an undelivered request, and a completion write that
keeps the old token. A write built from the snapshot's copy alone could put a retired token on disk with the marker
cleared, and a restart would send it.

A record loaded with its marker set is needs-login, unless its token slot holds its access token back. The service
can't know whether the provider retired the token on disk, and trying it to find out could make a provider treat it as
stolen. A slot holds its access token back only after a failed completion write, and the next write that succeeds
stores the slot's refresh token. So a config check, which builds the serving snapshot from the records in the vault
again ([config-approval.md](config-approval.md#steps-and-service-states)), keeps that slot and the record usable.
The check asks the slots which of them hold back while it holds the service-wide lock, so none starts or stops holding
back before its snapshot is served. Once the retried write lands, that snapshot's copy of the record is still marked,
but the slot's refresh token is the one every later refresh and write sends, so the record stays usable.
The marker counts at start, at unlock, and after `lock`, a failed config check or Unavailable has cleared the slots.
`rm` and `replace` can't interleave with the transaction, since both take the same lock.

### Needs login

**Needs login** is a credential standing: the account record holds no refresh token the service may use, and only a
new login clears it. Routes naming it answer `503` with the fixed body `service unavailable`, and the audit log's
reason is `credential_needs_login`. Other routes keep serving, and `status` and `list` show it with its cause.

- Durable when the record's marker is set: found again at every start until a login.
- Otherwise held in the token slot only. After a restart the service tries the refresh token again and, if the
  provider still refuses it, finds needs-login again at the cost of one provider request.

### Upstream 401

A `401` from the upstream on a route that names an account record drops the slot's access token if, and only if, the
slot still holds the generation the request used, so a late `401` can't discard a token refreshed since. The `401` goes
to the caller; the request is never sent again, because request bodies stream and a send may already have had its
effect. This takes up future spec §1.2's "may refresh once and retry once" as "doesn't retry in v1". The minimum retry
interval stops a caller that keeps getting `401` from causing a refresh per request.

## Failures

| What happens | Answer |
|---|---|
| Provider refuses the refresh token (`invalid_grant`, GitHub `bad_refresh_token`) | Needs login, cause *refused*. Rotating: the marker stays set, so it is durable |
| Refresh request timed out or failed after it may have been delivered | Rotating: needs login, cause *uncertain*. Non-rotating: the request uses the current access token while it is still valid, else gets `503`; retry after the minimum interval |
| Refresh request certainly not delivered (connect or TLS failure) | Rotating: clear the marker (one more write, carrying the refresh token step 3 sent). If that write fails, the marker stays set: the slot serves on, the next refresh writes the marker again, and a config check or restart before then finds needs login, cause *uncertain*. Both: the request uses the current access token while it is still valid, else gets `503`; retry after the minimum interval |
| Rotating: the refresh exchange started, whether or not its request was sent, and was dropped before it ended (its caller went away) | Needs login, cause *uncertain*, as for a request that may have been delivered: the old refresh token is never sent again |
| Provider answers 5xx, an error other than a refusal (such as `invalid_client`), or a response that doesn't parse | As *certainly not delivered* for `rotation = "never"`; as *uncertain* for `always` |
| Record loaded with the marker set | Needs login, cause *uncertain*, unless its token slot holds its access token back ([Rotating refresh](#rotating-refresh)) |
| Rotating: the completion write fails after the provider answered | The slot keeps the new refresh token and holds the new access token back; routes naming the record answer `503`, `token_unavailable`. The next acquire retries the write and then publishes the token ([A failed completion write](#rotating-refresh)). The marker stays set on disk, so a restart finds needs login, cause *uncertain*. Audited as `credential.refresh-write-failed` |
| Rotating: the provider answers with an access token but no refresh token | The provider didn't rotate this time, so the old refresh token stays valid ([RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6)). The completion write keeps the refresh token step 3 sent and clears the marker |
| Client record damaged, missing or not an OAuth client record, or an account origin outside the client definition's `resource_hosts` | The account record is [unusable](glossary.md#terms), with cause *client damaged*, *client missing*, *not a client record* or *origin outside resource hosts*; its routes are unavailable, as for a damaged record, and other routes serve. `status` and `list` show `unusable (<cause>)`. This is checked before needs login |
| Service-wide lock busy and the token expired (rotating) | `503`, `token_unavailable` |
| Login: state mismatch, `error` in the pasted address, account mismatch, scopes missing, presence refused | The exchange fails with its own error; no record changes. A new grant is revoked only when its account was verified and no account record holds that account with that client ([Login](#login) step 7) |
| Revocation fails | A notice to the CLI and an audit event; the command still succeeds |

## Provider requests

A **provider request** is a request the service itself sends to a provider endpoint: a token request, an account
request (GitHub `/user`) or a revocation. Caller requests never become provider requests, and the reverse.

- `iron-vault-policy` builds and checks it, purely: the URL must equal one of the endpoints sealed in the client
  record's definition; HTTPS, no user info, query or fragment; the endpoint's one method; headers from a fixed set
  (`Accept`, `User-Agent`, `Content-Type`, Basic auth for `client_secret_basic`, and `Authorization: Bearer` with the
  new access token on the account request only); a form body built from a closed set of fields; and the URL's origin
  must be among the client record's permitted origins. The result is a `CheckedProviderRequest`, which only that
  check makes.
- The upstream client sends it with a sibling of `send`, built-in roots only (never a route's pinned CA), no
  redirects, and reads at most 16 KiB of response into zeroizing memory. A provider response is never relayed to a
  caller or the CLI. A login error can name `invalid_grant` or `bad_refresh_token`, but in fixed text the service picks
  from its own list, so the error copies no response byte.
- Besides a caller request's slot, a provider request is the only way a secret leaves the service: the client secret
  in the form body or the Basic header; the code, verifier and refresh token in the form body of a token request; the
  refresh token in a revocation; and the new access token in the account request's bearer header. It is the one place
  a secret may go into a body (spec [§9](iron-vault-specification.md#9-url-header-and-slot-rules)).

## Scrubbing

A response on a route that names an account record is scrubbed of the access token it carried, in every encoding the
static kind uses, and also of the refresh token and the client secret, which should never appear there.

## Removal

`rm` of an account record needs owner presence, as now. The service removes the record durably first, then revokes
with the material it still holds in memory: `rfc7009` sends the refresh token to the revocation URL. With `none`, a
notice tells the owner to revoke the app's access at the provider.

The token revoked, here and in [Login](#login) step 7, is the grant's newest refresh token. The write that removes or
replaces the record copies it from the record's token slot when a failed write left the slot holding a refresh token
the record doesn't, and from the record otherwise. The copy never waits for a refresh in flight.

- With `rotation = "always"`, a refresh holds the service-wide lock for its whole transaction, and so does the write, so
  the token can't change between the copy and the write.
- With `never`, a refresh holds only the slot's mutex while its request is out. A refresh already sending its request
  when the copy is made can still put a newer refresh token in the slot afterwards. That token isn't revoked, and
  `credential.revoked` can still be logged for the token that was.

Revocation, here and in [Login](#login) step 7, runs once the change has settled in Ready and the service-wide lock is
released, so a slow provider never holds the lock. The service reads the client record again, by the record ID the
grant names, for the request. Success is a `2xx` answer with no `error` field; an `error` that is null isn't one, as in a
token response. Anything else (not serving, the client record unreadable, the request undelivered, an `error` field, a
body that starts as a JSON object but isn't one, another status) is a notice telling the owner to revoke at the provider
and a `credential.revoke-failed` event; the command still succeeds. Only a body that starts as a JSON object is searched
for `error` ([Provider definitions](#provider-definitions)), so a refusal sent as plain text, HTML, a form-encoded body
or a compressed body counts as success. A change that committed but did not
settle in Ready (`committed-not-active`) sends nothing, whatever the client's definition: the grant is let go of all the
same, so a notice tells the owner to revoke at the provider and `credential.revoke-failed` logs `not_serving`. A write whose commit is uncertain, or a
login whose serving snapshot is withdrawn while it runs, revokes nothing and tells the owner nothing: the grant's tokens
are dropped unrevoked.

## Migration

Record files go into a bundle byte for byte, so account records travel with their refresh tokens. A Google token then
works on both machines. A GitHub token rotates on its first refresh, so if both machines run, the slower one finds its
token refused and its record needs login. That fails closed; the migration recipe says to stop the source first.

## Audit events

New events, in the `credential` subject, named in [audit-logging.md](audit-logging.md#catalogue) by the tickets that
emit them:

| Event | When | Fields beyond the usual |
|---|---|---|
| `credential.oauth-client-added` | A client record is enrolled | `credential`, token endpoint host |
| `credential.login` | A login wrote a record | `credential`, client, verified display name (escaped), `login_outcome`: `added`, `same_account`, `account_changed`, `widened` |
| `credential.login-refused` | A login ended without writing | `credential`, client, `refusal`: the error code's name in snake_case, or `cancelled` |
| `credential.refreshed` | A refresh succeeded | `credential`, client, rotated |
| `credential.refresh-failed` | A refresh failed without needs-login | `credential`, client, failure category, provider HTTP status |
| `credential.refresh-write-failed` | A rotating refresh succeeded at the provider but its completion write failed, so the access token is held back; level `ERROR` | `credential`, client, `error_kind` |
| `credential.needs-login` | A credential became needs-login | `credential`, client, cause |
| `credential.revoked`, `credential.revoke-failed` | A revocation was accepted; a revocation was not sent or not accepted, level `WARN`. A `none` definition gets the notice only, with no event | `credential`, client; and failure category (`not_serving`, `client_unreadable`, `request_check`, `not_delivered`, `maybe_delivered`, `server_error`, `unparseable`, `refused`), provider HTTP status |

New request reason codes: `credential_needs_login` and `token_unavailable`, both `503`. No event carries a token, code,
state, verifier, client secret or provider response body.

## Threats

- **A compromised CLI sees the pasted address.** It holds a code and the state, but redeeming the code needs the
  verifier, which never leaves the service, and the client secret. The same holds for a program listening on the
  redirect port.
- **Account substitution.** A compromised CLI can see the PKCE challenge in the consent URL, start its own consent with
  that challenge for an account it controls, and paste that code back, which the service's verifier would redeem.
  Defences: the verified account must equal `--account`; a login that changes the account of an existing record
  needs owner presence; and the [approval summary](config-approval.md) of a route that names an account record shows
  its verified account, so the owner sees whose mailbox a route reaches before approving it. Their limit: a first
  login asks for no presence, and the compromised CLI that pastes the code also sends `--account`, so the account
  check stops a mistake but not this attack. What stops it is the approval summary alone. A config can't name a
  credential the vault lacks ([spec §12](iron-vault-specification.md#12-configuration-approval-and-reload)), so no
  route reaches a new record until an approval that shows its verified account, and the owner has to read it there. A
  compromised desktop can fake that screen too, as it can any presence summary.
- **Token endpoint substitution.** Endpoints are sealed into the client record at enrollment, which shows them;
  no config names one, and a provider request's URL must equal one of them. Pointing an existing account at other
  endpoints means another client record, which needs owner presence at login.
- **A hostile definition file.** Whoever enrolls a client is an admin principal, and the secret a bad file would
  leak is the one that admin types. The summary at enrollment shows every endpoint, the redirect and the resource
  hosts, and the validation refuses a non-loopback redirect, a service-set consent parameter and a resource
  host that fails the public suffix check ([Provider definitions](#provider-definitions)).
- **Sending the token elsewhere.** An access token goes only into a caller request that passed the final check against
  the account record's origins, which match the client record's `resource_hosts`, and once, at login, into the
  account request to the URL sealed in the client record's definition.
- **Refresh storms.** The rate limit is charged before acquiring; refresh is single-flight; the minimum retry interval
  bounds retries; a `401` drops only the generation it was answered with.
- **Old backups and bundles.** A Google refresh token in an old bundle works until revoked. `rm` revokes; the owner can
  also remove the app's access in the Google account.
- **Crash during rotation.** The marker makes the outcome needs-login, never a retry of a token the provider may have
  retired.

## Release checks

From [future spec §1.5](future-specifications.md#15-v1-release-checks), as this design meets them:

- A Google login and a GitHub App login, by paste-back, through a Compose deployment and through a remote one.
- No admin response carries a verifier, code, refresh token, access token or client secret.
- Login again to the same account (no presence), to another account (presence), with an added scope (presence); a
  state that doesn't match; an `error` in the address; an account that doesn't match `--account`; scopes unticked.
- A provider request to any URL not in the client record's definition is refused before it is sent.
- A custom definition (a mock OIDC provider with `client_secret_basic`) enrolls, logs in and refreshes; a definition
  with an unknown field, an `http` endpoint, a redirect other than `http://127.0.0.1:<port>/`, a service-set
  `authorize_params` key, or a public-suffix resource host (`*.com`, `*.github.io`,
  `*.compute.amazonaws.com`) is refused; `*.example.com`
  admits `api.example.com` and refuses `a.b.example.com` at login; a rotating mock declared `never` ends in
  needs-login, never a wrong send.
- A rotating mock whose completion write fails answers `503` until a retried write stores the new refresh token, even
  while the held-back token is valid and the service-wide lock is busy, then serves the new access token; a config
  check in between keeps the slot, and a restart in between ends in needs-login. After two successful rotations, an
  undelivered third request clears the marker with the second rotation's refresh token on disk. No path sends the old
  refresh token again. A rotating mock that answers without a refresh token keeps the old one.
- Concurrent requests during a refresh make one provider request; the minimum retry interval holds under a stream of
  `401`s.
- Crashes before the refresh request, after the provider's response, during the record write and after the directory
  fsync, by the fault filesystem, each ending with a usable token or needs-login, never a retry of the old token.
- A live run: the refresh token survives a week of unattended running with the Internal user type; revoking one Google
  refresh token, does it revoke the grant (decides [Login](#login) step 7); GitHub's loopback callback rule.

## Open questions

None open. Request-content restrictions ([future spec §1.4](future-specifications.md#14-request-content-restrictions))
are their own epic.
