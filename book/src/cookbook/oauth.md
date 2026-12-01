# Log in to an OAuth provider

*The commands, prompts and messages below match the code. The test suite runs logins and refreshes with the shipped
definitions against a test provider. The GitHub OAuth App definition passed a one-off test of login, repeat login and
refresh against that provider, which isn't in the suite. **None of these definitions has had its release check against
the real provider yet**, so check that a login and a refresh work before you rely on them. The GitHub pages and answers
below follow GitHub's documentation.*

Let an application call Gmail, Google Calendar or the GitHub API through Iron Vault without holding an OAuth token.
You sign the provider account in once with `iron-vault login`. Iron Vault keeps the refresh token in an encrypted
**OAuth account record**, refreshes the access token itself, and puts it in each request on a route that names the
record. The application holds a caller token and a placeholder, as for a static key.

Two kinds of record take part:

- An **OAuth client record** holds one provider app's client ID and client secret, and the **provider definition**
  that says how to talk to that provider. `add --kind oauth-client` makes it. No route may name it.
- An **OAuth account record** holds one signed-in account's refresh token, granted scopes and verified account, and
  names its client record. `login` makes it, and routes name it like any credential.

Login is **paste-back**: the service shows a consent URL, you open it in any browser, and after you consent the browser
is sent to `http://127.0.0.1:42213/?code=…&state=…`. Nothing listens there, so the browser shows a connection error;
you copy the whole address from its address bar and paste it at the prompt. The service checks the `state` and redeems
the code with a PKCE verifier only it holds, so the address is no use to anyone else. This works the same from a
protected install, a Compose deployment or a remote machine, since the browser need not run where the service does.

Run every `iron-vault` command through `sudo` on a protected install (see [`sudo` in a protected
installation](../reference/cli.md#sudo-in-a-protected-installation)), or without it in development mode.

## Before you start

- The service running and Ready, with a listener and a caller, as in [getting started](getting-started.md) or the
  [Compose recipe](compose.md).
- Your **whole** config file, called `config.toml` below. `add` and `login` don't make a route: you add one to this
  file and approve it. **Approving a file replaces the entire config**, so a file that holds only the new route
  removes every other route and caller. If you no longer have your file on a protected install, start from a copy of
  the approved one. This overwrites any `config.toml` in the current directory:

  ```sh
  sudo install -o "$USER" -m 600 /etc/iron-vault/config.toml config.toml
  ```

  Edit the copy, never the file in `/etc/iron-vault`: the service refuses a config that doesn't match its approval.
  For other installs, see [files and locations](../reference/files.md).
- The approval passphrase, for `config approve`, and for a login that changes the account or the client, or adds a scope or origin.
- An account with the provider, and the rights to register an app there.

## Google

The shipped `google` definition asks for `openid` and `email` on every login, proves the account by the `id_token`
Google returns, and refreshes without rotation: a refresh writes nothing to disk. Its resource hosts are
`gmail.googleapis.com` and `www.googleapis.com` (Calendar). Another Google API host needs [a definition of its
own](#another-provider).

### 1. Register a Desktop client

In the [Google Cloud console](https://console.cloud.google.com/), in a project of your Workspace:

1. Enable the APIs you will call, such as the Gmail API and the Google Calendar API.
2. Set up the OAuth consent screen with the **Internal** user type. Google gives refresh tokens that expire after seven
   days to an External app in Testing
   ([Google: refresh token expiration](https://developers.google.com/identity/protocols/oauth2#expiration)), which
   would end unattended running within a week. The Internal user type needs a Google Workspace.
3. Create an OAuth client of type **Desktop app**. Google accepts any loopback port for a Desktop client, so there is
   no redirect to register. Keep the client ID and client secret to hand.

### 2. Enroll the client

```sh
sudo iron-vault add google_client --kind oauth-client --provider google
```

The service first shows the definition the record will seal, with every default filled in, and the origins the client
secret may be sent to, then prompts for the client ID (echo on) and the client secret (echo off):

```text
OAuth client google_client will seal this provider definition:
  authorize = "https://accounts.google.com/o/oauth2/v2/auth"
  token = "https://oauth2.googleapis.com/token"
  redirect = "http://127.0.0.1:42213/"
  scopes = "required"
  add_scopes = ["email", "openid"]
  rotation = "never"
  client_auth = "client_secret_post"
  resource_hosts = ["gmail.googleapis.com", "www.googleapis.com"]
  min_retry_seconds = 60
  refresh_margin_seconds = 300

  [authorize_params]
  access_type = "offline"
  prompt = "consent"

  [account]
  style = "id_token"
  issuers = ["accounts.google.com", "https://accounts.google.com"]

  [revoke]
  style = "rfc7009"
  url = "https://oauth2.googleapis.com/revoke"
Its permitted origins, the only ones the record can reach: accounts.google.com:443, oauth2.googleapis.com:443.
Client ID for google_client:
Client secret for google_client:
added google_client (oauth_client) as record 5f0c…
```

The definition is sealed: editing the file or a config later cannot move the client secret to another endpoint. To
change the client secret or the definition, enroll a new client record and sign each account in again with it.

### 3. Sign the account in

Name every scope the application needs, and every resource host its routes reach:

```sh
sudo iron-vault login google_naomi --client google_client \
    --scope https://www.googleapis.com/auth/gmail.send \
    --scope https://www.googleapis.com/auth/calendar.events \
    --scope https://www.googleapis.com/auth/calendar.freebusy \
    --origin gmail.googleapis.com --origin www.googleapis.com \
    --account naomi@example.com
```

```text
Open this address in a browser and consent:
https://accounts.google.com/o/oauth2/v2/auth?…
Address your browser was sent to:
```

Open the URL, sign in as `naomi@example.com`, and leave every scope ticked. Paste the address the browser ends on:

```text
exchanging the code
signed in google_naomi as naomi@example.com (https://accounts.google.com): added
granted scopes: email openid https://www.googleapis.com/auth/calendar.events …
```

The login is refused, and nothing is written, if the pasted address carries another login's `state`
(`state-mismatch`) or an `error` (`consent-refused`), if Google verified another account than `--account`
(`account-mismatch`), or if you unticked a scope (`scopes-missing`). Each needs a fresh `login`; a code is never
redeemed twice. See [`login` errors](../reference/errors.md#login).

`list` shows the account record with its client, verified account and scopes, never a token:

```text
google_client  oauth_client (token oauth2.googleapis.com, rotation never)  accounts.google.com:443,oauth2.googleapis.com:443  healthy
google_naomi  oauth_refresh (client google_client, account "naomi@example.com", issuer "https://accounts.google.com", scopes …)  gmail.googleapis.com:443,www.googleapis.com:443  healthy
```

### 4. Route to it

An account record fills a header slot. Add a route to your config that names it, and grant the route to the caller:

```toml
[routes.gmail]
prefix = "/gmail"
upstream = "https://gmail.googleapis.com"
credential = "google_naomi"
slot = { header = "Authorization", format = "Bearer {}" }
methods = ["GET", "POST"]
paths = ["/gmail/v1/users/me/**"]
rate_limit = { requests = 120, per_seconds = 60, burst = 20 }
```

```sh
sudo iron-vault config approve config.toml
```

The approval summary ends with the account each route reaches, so you see whose mailbox it is before you sign:

```text
accounts:
  route gmail: credential google_naomi reaches "naomi@example.com" (issuer "https://accounts.google.com", subject "1084…") through client google_client
```

The broad path grant is a choice: it lets the caller do anything those scopes allow under `/gmail/v1/users/me/`.
Narrow `paths` and `methods` to what the application needs.

### 5. Check that it worked

Replace `http://127.0.0.1:7878` with the URL on your listener's line in `iron-vault status`. If that line shows a
wildcard address, `https` or `unix:`, first see [which address a caller
uses](../reference/states.md#which-address-a-caller-uses). If your caller is a Unix account on a Unix socket, use
`http://localhost` instead, and replace the `-H` option and its value with `--unix-socket` and the path after `unix:`:

```sh
curl -s -H "Proxy-Authorization: Bearer $(cat ~/.iron-vault-tokens/me)" \
    http://127.0.0.1:7878/gmail/gmail/v1/users/me/profile
```

Gmail answers with the account's profile. The first request refreshes the access token, which the service then reuses
until five minutes before it expires. A `credential.refreshed` event in the [audit log](../reference/audit-log.md)
records each refresh.

### When the caller gets `503`

A route that names an account record answers `503` with the body `service unavailable` when no access token can be had.
The audit log's `request.completed` event gives the `reason`:

- **`credential_needs_login`**: the provider refused the refresh token. Google does this when the user changes their
  password (Gmail scopes), when the grant is revoked, or when the token went unused for six months. A
  `credential.needs-login` event records it once, and `status` shows it:

  ```text
  credential google_naomi: needs login (refused); unavailable routes: gmail
  ```

  Run the same `login` again. Signing the same account in again with the same client and no new scope or origin needs no
  approval passphrase; other routes keep working meanwhile.
- **`token_unavailable`**: the last refresh failed, or the upstream answered `401` and the service dropped the token.
  The service waits 60 seconds after a refresh attempt before the next one, so a caller that keeps getting `401` can't
  make it refresh on every request. Retry after a minute. If it persists, `credential.refresh-failed` says why.

A `401` from Gmail itself goes to the caller as it came, and the request is never sent again.

## GitHub OAuth App

A GitHub **OAuth App** gets its access from scopes that you choose, and reaches what both the scopes and the signed-in
user allow. No definition for it is shipped, so this section writes one. The shipped `github-app` definition asks for no
scopes: an OAuth App can sign in with it, but its token [reads public information
only](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps).

**The `repo` scope can write to every repository the user can write to**, and GitHub has no read-only scope for private
repositories. Iron Vault's `methods` and `paths` limit what a caller can do with the token. If the token itself must be
read-only or reach only chosen repositories, use a [GitHub App](#github-app) instead.

### 1. Register the OAuth App

Under **Settings → Developer settings → OAuth apps**, click **New OAuth App**, or **Register a new application** if
you have none (for an organization's app, start from the organization's **Settings**). Fill in [the
form](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app):

1. Enter the **Application name** and **Homepage URL**.
2. Set the **Authorization callback URL** to `http://127.0.0.1:42213/`.
3. Leave **Enable Device Flow** clear.
4. Leave **Expire user access tokens** ticked. The service needs the refresh token that comes with an expiring token.
5. Click **Register application**.
6. On the app's page, generate a client secret, and keep the client ID and secret to hand.

The form doesn't ask for scopes: each login asks for them, and the definition below lists them.

### 2. Choose the scopes

Save this as `github-oauth-app.toml`:

```toml
authorize = "https://github.com/login/oauth/authorize"
token = "https://github.com/login/oauth/access_token"
scopes = "none"
add_scopes = ["repo", "read:org", "gist"]
account = { style = "userinfo", url = "https://api.github.com/user", subject = "id", display = "login" }
rotation = "always"
client_auth = "client_secret_post"
revoke = { style = "none" }
resource_hosts = ["api.github.com"]
```

These three are the minimum scopes that GitHub's own `gh` command asks for in a token. Leave out any you don't need:

| Scope | What it allows |
|---|---|
| `repo` | Read and write public and private repositories, including code, issues, pull requests and webhooks |
| `read:org` | Read organization and team membership, and organization projects |
| `gist` | Write gists |

Add others only for an application that needs them:

| Scope | What it allows |
|---|---|
| `workflow` | Add and update GitHub Actions workflow files |
| `read:project`, or `project` to write too | Read user and organization projects. `gh project` asks for `project` |
| `notifications` | Read notifications and mark them as read, watch repositories, and manage thread subscriptions |
| `user:email` | Read the user's email addresses |

Avoid broad scopes such as `admin:org` and `delete_repo`. GitHub [describes every
scope](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps).

**Put the scopes in `add_scopes`, not in `--scope`.** GitHub separates the scopes it grants with commas, but the service
expects spaces. It reads `gist,read:org,repo` as one scope, so a login with several `--scope`s fails with
`scopes-missing`. Here, `scopes = "none"` refuses `--scope`, but login still asks for everything in `add_scopes`. The
service **doesn't check that these were granted**, so [check them yourself](#5-check-the-sign-in-scopes-and-refresh).

### 3. Enroll the client and sign in

```sh
sudo iron-vault add github_oauth_client --kind oauth-client --provider ./github-oauth-app.toml
sudo iron-vault login github_octo --client github_oauth_client --origin api.github.com --account octocat
```

`--account` is the GitHub login. Open the consent URL, check the access GitHub lists, and authorize the app. If the
consent page lists organizations, check the access to each one you need. Paste the address the browser ends on:

```text
signed in github_octo as octocat (https://api.github.com): added
granted scopes: gist,read:org,repo
```

Compare the `granted scopes` line with `add_scopes`; the order doesn't matter. GitHub can grant less than you asked for,
and leaves out a scope that another one includes. If login says `its answer has no refresh_token`, the app's tokens don't
expire. Turn expiry on in the app's settings and log in again, or add `offline_access` to `add_scopes` and enroll
the client again under a new name: GitHub then sends a refresh token whatever the app's setting.

#### Change the scopes, or move from the `github-app` definition

A client record's definition is sealed, so each change needs a new client record. The OAuth App can stay the same: use
its client ID and secret again, or generate a new secret if you no longer have it. Use your own record and account names:

1. Edit `github-oauth-app.toml` and enroll it under a name you haven't used, such as `github_oauth_client_2`.
2. If you're using the same OAuth App, and want to drop scopes or end the old tokens, [revoke its
   access](#revoking-a-github-grant) **now**. Routes that use the account may stop working until you sign in again.
3. Log in to the **same account record** with the new client. This needs the approval passphrase, because the client
   changes. If the record's name and origin stay the same, your config doesn't change.
4. **If it's the same OAuth App, don't revoke its access after this login**, even though the service tells you to
   revoke at the provider. GitHub would end every token the app has for that user, including the new one.
5. Run [the checks](#5-check-the-sign-in-scopes-and-refresh), then remove the old client record with
   `sudo iron-vault rm`.

### 4. Add the route

Until you approve a route for it, a request to `/github` gets `404` with the body `not found`. Make two changes to your
[whole config file](#before-you-start), and keep everything else in it.

Add the route:

```toml
[routes.github]
prefix = "/github"
upstream = "https://api.github.com"
credential = "github_octo"
slot = { header = "Authorization", format = "Bearer {}" }
methods = ["GET"]
paths = ["/user", "/repos/*/*/issues"]
rate_limit = { requests = 5000, per_seconds = 3600, burst = 50 }  # GitHub allows 5,000 requests an hour per user
```

`credential` is the **account** record that `login` made, not the client record. `/user` is for the checks below, and
`/repos/*/*/issues` stands for what your application calls: replace it with the application's own paths, and set
`methods` to match.

**Think twice before you allow `POST /graphql`.** Every GraphQL query and change uses that one request, so `methods`
and `paths` can't tell them apart. The caller could do anything the token's scopes allow through GraphQL, including
writes to private repositories.

Then grant the route to the caller: add `"github"` to the `routes` list the caller already has. For example, if
`[callers.me]` has `routes = ["httpbin"]`, change that line to:

```toml
routes = ["httpbin", "github"]
```

Check the file, then approve it:

```sh
iron-vault config check config.toml
sudo iron-vault config approve config.toml
```

Before you type `yes`, check that the approval summary adds the `github` route, grants it to your caller, and names the
GitHub account you expect under `accounts:`. Check too that it **removes nothing you want to keep**. The route works as
soon as the config is approved, with no restart.

#### GitHub's limit: 5,000 requests an hour

GitHub allows [5,000 REST requests an hour for each
user](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api), and 15,000 for a member of a
GitHub Enterprise Cloud organization that owns or approved the app. The route's `rate_limit` matches the 5,000:

- **Your other tools share it.** GitHub also counts the user's personal access tokens and their other apps, which Iron
  Vault can't see. Lower `requests` to leave room for them. If several routes use the same account, split the 5,000
  between them, because each route has its own limit.
- **The route's limit is an average**, about 83 requests a minute. After a quiet spell, `burst` allows 50 requests at once,
  so one hour can reach 5,050. To stay within 5,000, set `requests = 4950`.
- **Other limits also apply.** They include 100 requests at once, shared with GraphQL; 900 points a minute for REST, where
  most reads cost 1 point and most writes 5; and 80 requests a minute and 500 an hour that create content. GraphQL has
  [its own hourly limit](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api)
  of 5,000 points for each user.

| Who refused | Answer | What to do |
|---|---|---|
| Iron Vault | `429` with the body `too many requests` | Wait for the seconds in `Retry-After` |
| GitHub | `403` or `429` with its own message | If there is a `Retry-After`, wait that long. Otherwise, if `x-ratelimit-remaining` is `0`, wait until `x-ratelimit-reset` (a Unix time). Otherwise, wait at least a minute, and longer after each further refusal |

That is for REST. GraphQL can report that its hourly limit is used up in a `200` answer, with an error message and
`x-ratelimit-remaining: 0`.

### 5. Check the sign-in, scopes and refresh

Each check covers something the one before doesn't. Run them in order, with your own caller token and the URL on your
listener's line in `iron-vault status` (`sudo iron-vault status` on a protected install). If that line shows a wildcard
address or `https`, see [which address a caller uses](../reference/states.md#which-address-a-caller-uses):

```sh
AUTH="Proxy-Authorization: Bearer $(cat ~/.iron-vault-tokens/me)"
GH=http://127.0.0.1:7878/github
```

If your caller is a Unix account on a Unix socket, set `GH=http://localhost/github` instead. In each command, replace
`-H "$AUTH"` with `--unix-socket /run/iron-vault/proxy.sock`, using the path after `unix:` on your listener's line.

The route's limit starts empty after an approval or an unlock, so the first request may get Iron Vault's `429`. Wait a
few seconds and try again.

**1. The sign-in and the route work.** Ask GitHub whose token it received:

```sh
curl -s -H "$AUTH" "$GH/user" | jq '{login}'
```

```json
{
  "login": "octocat"
}
```

The name must be the account you signed in. Otherwise, look at the answer without `jq`:

- **`503`:** see [when the caller gets `503`](#when-the-caller-gets-503).
- **`404` with the body `not found`:** no approved route has this prefix, so go back to [step 4](#4-add-the-route).
- **`403` with the body `forbidden`:** the caller isn't granted the route, or its `methods` or `paths` don't allow the
  request.
- **Another plain-text answer:** see [request refusals](../reference/errors.md).

**This check passes even for a token with no scopes**, so go on to the next two.

**2. The token has its scopes and its hourly limit.** GitHub names both in its response headers, which Iron Vault passes
on:

```sh
curl -si -H "$AUTH" "$GH/user" | grep -iE '^x-(oauth-scopes|ratelimit-(limit|remaining)):'
```

```text
x-oauth-scopes: gist, read:org, repo
x-ratelimit-limit: 5000
x-ratelimit-remaining: 4998
```

The headers' order and the remaining count will differ.

- **`x-oauth-scopes` lists every scope you need**, apart from any that another scope includes. If it is empty or lacks
  one, check `add_scopes` in the definition that `add` showed, then [sign in with the right
  scopes](#change-the-scopes-or-move-from-the-github-app-definition). Editing the file alone changes nothing.
- **`x-ratelimit-limit` is `5000`**, or `15000` with the Enterprise Cloud limit. If it's lower than the route's
  `requests`, lower the route's limit to match.

**3. The application's own request works.** Make a request it needs, on a **private** repository. A public one proves
nothing, since a token with no scopes can read it too:

```sh
curl -si -H "$AUTH" "$GH/repos/OWNER/PRIVATE-REPO/issues?per_page=1"
```

`200` with a JSON list, which may be empty, shows that the token can read the private repository's issues. If your
application calls something else, such as a write, test that too: this request doesn't cover it. A `404` in JSON comes
from GitHub, which hides private repositories from callers that can't see them:

- Check the spelling, that the signed-in user can open the repository, and that check 2 lists `repo`.
- **For an organization's repository**, the organization may [restrict OAuth
  Apps](https://docs.github.com/en/organizations/managing-oauth-access-to-your-organizations-data/about-oauth-app-access-restrictions),
  as new organizations do by default. As the signed-in user, open **Settings → Applications → Authorized OAuth Apps**, and
  click the app. Beside the organization, click **Request access**, then **Request approval from owners**. An
  organization owner then approves it. An app that the organization owns needs no approval.

**4. The token refreshes, and the new refresh token is stored.** Login doesn't keep an access token, so the first request
that needs one makes the service refresh. Set `LOG` as in [investigate with the audit
log](investigate-audit-log.md#prerequisites), and leave out `sudo` in development mode:

```sh
sudo jq -c 'select(.event == "credential.refreshed" and .credential == "github_octo")
    | {timestamp, level, rotated}' "$LOG"
```

```json
{"timestamp":"…","level":"INFO","rotated":true}
```

In the newest line, `rotated` must be `true` and `level` must be `INFO`. To show that the stored token works, clear the
access token from memory and make the service refresh again. **This stops every route until you unlock:**

```sh
sudo iron-vault lock
sudo iron-vault unlock
curl -s -H "$AUTH" "$GH/user" | jq '{login}'
```

The request names the same account, and running the `jq` command on the log again shows a new `credential.refreshed`
line. That refresh could only use the stored refresh token. If the request gets `503` instead, see [when the caller gets
`503`](#when-the-caller-gets-503).

GitHub's access token lives eight hours. The service refreshes it from half its lifetime on, and waits five minutes
between refresh attempts unless the access token is cleared by a lock or restart. GitHub sends a new refresh token on
every refresh, and the service stores it before it uses the new access token, so a crash never leaves it holding a spent
token as if it were good.

### Revoking a GitHub grant

GitHub's revocation call isn't the standard one, so both GitHub definitions say `revoke = { style = "none" }`. When `rm`
removes the account record, or a login moves it to another account or client, the service tells you to revoke at the
provider instead of doing it. Revoke on the account that signed in:

- **OAuth App:** **Settings → Applications → Authorized OAuth Apps**, then **Revoke** in the app's **⋯** menu.
- **GitHub App:** **Settings → Applications → Authorized GitHub Apps → Revoke**.

**For an OAuth App, this ends [every token the app has for that
user](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation)**,
including tokens in another record. If a login only moved the record to another client for the same OAuth App, don't
revoke afterwards.

If a rotation's outcome is unknown, say the service crashed after sending the refresh, the record needs login with cause
`uncertain`, rather than risk sending a spent refresh token. Run `login` again.

## GitHub App

Use a **GitHub App** instead when the token needs narrower access: you choose read-only or write for each permission, and
which repositories it's installed on. Its tokens can still read public resources. The shipped `github-app` definition
takes no scopes, and its resource host is `api.github.com`. Like the OAuth App definition, it proves the account by one
request to `https://api.github.com/user`, and rotates.

### Register and install the GitHub App

Under **Settings → Developer settings → GitHub Apps → New GitHub App** (for an organization's app, start from the
organization's **Settings**). Steps 1 to 5 are [one
form](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app), in this
order. If it has no **Webhook** or **Permissions** section, or its button says **Register application**, it's the OAuth
App form: open **GitHub Apps** instead.

1. Fill in the name and **Homepage URL**, and set the **Callback URL** to exactly `http://127.0.0.1:42213/`. GitHub
   documents a flexible loopback port for OAuth Apps but not for GitHub Apps, so register this address as it is.
2. Leave **Expire user authorization tokens** ticked. The service needs a refresh token, which GitHub sends only for
   expiring user tokens.
3. Under **Webhook**, clear **Active**; the service needs no webhook.
4. Under **Permissions**, set each permission the application needs, such as **Issues** to **Read-only** under the
   repository permissions. **A new app has none**, and without them it can sign in and read public resources, but
   can't reach your private repositories.
5. Choose where the app can be installed, then click **Create GitHub App**.
6. On the app's settings page, generate a client secret, and keep the client ID and secret to hand.
7. Click **Install App**, then **Install** beside the account or organization whose repositories it will reach, and
   choose the repositories. GitHub leaves that choice out if the app has no repository permissions. Signing in doesn't
   install the app.

#### Change the webhook or permissions later

Under **Settings → Developer settings → GitHub Apps**, click **Edit** beside the app:

- **Webhook:** clear **Active** under **Webhook**, and save if the page offers it.
- **Permissions:** open **Permissions & events**, set the permissions, and click **Save changes**.

**Added permissions do nothing until they are approved.** If the app is already installed, the owner of each account it
is installed on must approve added repository or organization permissions; GitHub emails them. Each user who
authorized the app must approve added account permissions. See [GitHub: modifying a GitHub App
registration](https://docs.github.com/en/apps/maintaining-github-apps/modifying-a-github-app-registration).

Then check which repositories the app can reach, since an app installed without repository permissions was never asked
to choose. Open the installation and look under **Repository access**:

- **Your own account:** **Settings → Applications → Installed GitHub Apps → Configure**.
- **An organization:** the organization's **Settings → GitHub Apps → Configure**.

The client record in the vault doesn't change: it holds no permissions.

### Sign in with the GitHub App

```sh
sudo iron-vault add github_app_client --kind oauth-client --provider github-app
sudo iron-vault login github_octo --client github_app_client --origin api.github.com --account octocat
```

Give no `--scope`: the definition refuses it. The `granted scopes` line says `none reported`. If `github_octo` already
signs in with an OAuth App, the login needs the approval passphrase, because the client changes. Your config doesn't
change if the record's name and origin stay the same, apart from the extra path below.

### Check the GitHub App

[Add the route](#4-add-the-route) as for an OAuth App, with `"/user/installations"` added to its `paths`. GitHub's 5,000
requests an hour for the user include requests a GitHub App makes for them, so keep the same `rate_limit`. Run [checks 1,
3 and 4](#5-check-the-sign-in-scopes-and-refresh), and run this in place of check 2, because a GitHub App has permissions
instead of scopes:

```sh
curl -s -H "$AUTH" "$GH/user/installations" \
    | jq '.installations[] | {app_slug, account: .account.login, repository_selection, permissions}'
```

Find the entry with your app's name and the account that owns the repositories. Its `permissions` must include each one
you set, such as `"issues": "read"`:

- **An error instead of a list**, from GitHub or from `jq`: run the `curl` command without `jq` to read GitHub's answer,
  and check that you registered a GitHub App, not an OAuth App, which has no installations.
- **No entry, or no output:** the app isn't installed on that account, or the signed-in user can't reach the
  installation. Install it, or sign in as a user who can.
- **`permissions` is empty or lacks one:** set it on the app, then get it approved, as in [change the webhook or
  permissions later](#change-the-webhook-or-permissions-later).

For check 3, use a private repository you chose for the installation. The OAuth App advice there about scopes and
organization approval doesn't apply. When GitHub refuses the request, it answers in JSON:

- **`403`, `Resource not accessible by integration`:** a permission is missing or not approved. GitHub's
  `X-Accepted-GitHub-Permissions` response header, which Iron Vault passes on, names what the request needs.
- **`404`:** check the spelling, the repositories chosen under **Repository access**, and that the signed-in user can open
  the repository. The token reaches only what the app and the user can both reach.

## Another provider

Adding a provider needs a definition file, not a code change. The [provider definition
reference](../reference/provider-definition.md) lists every field and rule; this section writes one for an OpenID
Connect provider, Acme, field by field. Read the provider's OAuth documentation for each value.

```toml
authorize = "https://id.acme.example/authorize"
token = "https://id.acme.example/token"
scopes = "optional"
add_scopes = ["openid", "email"]
account = { style = "id_token", issuers = ["https://id.acme.example"] }
rotation = "never"
client_auth = "client_secret_basic"
revoke = { style = "rfc7009", url = "https://id.acme.example/revoke" }
resource_hosts = ["api.acme.example"]
```

- **`authorize`** and **`token`**: the authorization and token endpoints, plain `https` URLs with no query or fragment.
  Fixed consent-URL parameters go in `authorize_params`, never in the URL.
- **`redirect`** (left out here): the loopback address the browser is sent to, `http://127.0.0.1:42213/` unless you
  set another port. Register it with the provider if it asks.
- **`scopes`**: `required` if every login must name a `--scope`, `optional`, or `none` if the provider sets
  permissions on the app.
- **`add_scopes`**: scopes every login asks for. An `id_token` provider needs `openid` here, and usually `email`, so
  the token names the account.
- **`account`**: how the service learns who signed in. `id_token` reads the token response's OpenID Connect
  `id_token`, whose `iss` must be one of `issuers` and whose `email` must be verified. A provider without one takes
  `{ style = "userinfo", url = "…", subject = "id", display = "login" }`: one GET with the new access token, naming the
  JSON fields that hold a stable ID and the name `--account` must match.
- **`rotation`**: `always` if the provider ever sends a new refresh token on a refresh, else `never`. If unsure, choose
  `always`: a wrong `never` fails closed, with the record needing login, but costs a login.
- **`client_auth`**: `client_secret_basic` if the token endpoint wants the client ID and secret as HTTP Basic,
  `client_secret_post` for the form body.
- **`revoke`**: the provider's [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) revocation endpoint, or
  `{ style = "none" }` if it has none, and the service will tell you to revoke at the provider.
- **`resource_hosts`**: the API hosts an account's tokens may be sent to: a host name, or `*.` and a host name, which
  matches exactly one more label. A public suffix such as `*.com` or `*.github.io` is refused, and so is
  `*.compute.amazonaws.com` ([resource hosts](../reference/provider-definition.md#resource-hosts)).

Enroll it from the file; a value with a `/` or ending in `.toml` is a path:

```sh
sudo iron-vault add acme_client --kind oauth-client --provider ./acme.toml
sudo iron-vault login acme_naomi --client acme_client --scope read --origin api.acme.example --account naomi@acme.example
```

A definition that breaks a rule is refused before any prompt, with `credential-invalid` and a message naming the field:

```text
invalid provider definition: unknown field `token_lifetime`, expected one of `authorize`, `token`, … at line 10, column 1
invalid provider definition: an endpoint follows the rules for a route's upstream URL: upstream URL must start with "https://" at line 2, column 9
```

## Reference

- [Provider definitions](../reference/provider-definition.md): every field, default and rule.
- [`add`](../reference/cli.md#iron-vault-add) and [`login`](../reference/cli.md#iron-vault-login) in the CLI
  reference, and the [`login` errors](../reference/errors.md#login).
- [Request refusals](../reference/errors.md): `credential_needs_login` and `token_unavailable`.
- [OAuth design](../../../design/oauth.md): login, refresh, the rotation transaction and the threats they meet.
