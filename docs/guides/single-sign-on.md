# Single sign-on (Google, Microsoft, GitHub, OpenID Connect)

Let people sign in to ROXIPAM with an account they already have, instead of a ROXIPAM password. Each organisation sets up its own providers, on **Settings > Single sign-on**:

- **Google**, **Microsoft** (Entra ID, one directory) and **GitHub**, with their addresses built in;
- **Other (OpenID Connect)**: Keycloak, Authentik, Okta, Auth0, Zitadel and anything else that publishes `/.well-known/openid-configuration`.

LDAP is not supported. Nothing changes until you enable a provider, and passwords and passkeys keep working next to it unless you switch them off.

- [Before you start](#before-you-start)
- [Set up a provider](#set-up-a-provider)
- [Who can sign in](#who-can-sign-in)
- [Single sign-on only](#single-sign-on-only)
- [Second step](#second-step)
- [Your own account](#your-own-account)
- [When it does not work](#when-it-does-not-work)
- [How it is protected](#how-it-is-protected)

## Before you start

- You need the **admin** role in the organisation. Settings write is not enough, because a provider decides who can sign in. Every change also asks for your password.
- `DEPLOY_SECRET_KEY` must be set in `.env`: it encrypts the client secrets.
- Single sign-on works on the organisation's **own domains** ([Branding and domains](branding-and-domains.md)). The default organisation can also use the host in `APP_URL`. On any other address there are no buttons. Google and Microsoft accept only `https://` addresses.
- ROXIPAM must be able to reach the provider over HTTPS. A provider on an internal address needs a server administrator to set [`OIDC_ALLOWED_NETWORKS`](../reference/configuration.md#single-sign-on).

## Set up a provider

1. On **Settings > Single sign-on**, press the provider under **Add a provider**. The dialog shows the **callback address**, for example `https://ipam.example.com/auth/oidc/google/callback`. The name in it cannot be changed later.
2. Create the application at the provider (see below) and register that callback address there. If the organisation has several domains, the provider's card lists one address per domain: register each one people sign in on.
3. Copy the client ID and client secret into the dialog, choose [who can sign in](#who-can-sign-in), type your password and save.
4. Press **Test**. It reads the provider's discovery document and signing keys. It cannot check the client ID and secret.
5. Edit the provider, tick **Show the button on the sign-in page**, and sign in once in a private window.

| Provider | Where to create the application | Notes |
|---|---|---|
| Google | Google Cloud console > APIs & Services > Credentials > OAuth client ID, type **Web application** | Anyone with a Google account can reach the sign-in, so list your domains under **Allowed email domains**. |
| Microsoft | Entra admin center > App registrations > New registration, **single tenant**; then Certificates & secrets | Enter the **Directory (tenant) ID**. The shared `common`, `organizations` and `consumers` endpoints are refused: only one directory can sign in. See the note on verified addresses below. |
| GitHub | GitHub > Settings > Developer settings > OAuth Apps | An OAuth App takes one callback address, so use one app per domain. The address used is a verified one, the primary first. |
| Other | A confidential web client with the authorization code flow | **Issuer URL** is the address before `/.well-known/openid-configuration`, for example `https://id.example.com/realms/main`. Leave the secret empty for a public client. |

**Microsoft and verified addresses.** Entra ID does not say whether an address is verified, and in some directories a user can hold an address they do not own. So by default nobody gets in until you do one of these:

- add the optional claim `xms_edov` to the ID token of the app registration, together with `email`. ROXIPAM then accepts the addresses Microsoft marks as verified; or
- list your domains and tick **Treat this provider's addresses as verified**, if your administrators control every address in the directory.

## Who can sign in

An account is linked to a provider by the provider's permanent ID for that person, never by email address. Someone who renames their mailbox keeps their account, and someone who inherits an old address does not get it.

At a person's **first** sign-in, ROXIPAM looks for an account with the same email address, links it if the rules allow, and otherwise creates an account if you allow that. The switches, per provider:

| Setting | Default | What it does |
|---|---|---|
| **Allowed email domains** | empty (any) | Only these domains, checked at every sign-in, for linked accounts too. Subdomains are not included. |
| **Require a verified email address** | on | The provider must say the address is verified. Always applies when domains are listed. |
| **Treat this provider's addresses as verified** | off | For a provider that manages these domains but does not say so. Needs allowed domains. Not offered for Google and GitHub. |
| **Link existing accounts by email** | verified on both sides | Also possible: *also when the account's own address is not verified here*, or *never*. The provider's address must be verified in every case. |
| **Create accounts for new people** | off | Creates an account at the first sign-in. Google and GitHub need allowed domains for this. |
| **Role of new accounts** | viewer | operator, viewer or client; never admin or a custom role (an admin gives those on **Users**). A new client sees nothing until you give them a group. |
| **Ask for a second step after single sign-on** | off | See [Second step](#second-step). |
| **Show the button on the sign-in page** | off | Enables the provider. Turning it off ends the sessions opened through it. |

By default an account's own address must be [verified in ROXIPAM](account-security.md#confirm-your-address) before it is linked: otherwise anyone who can type an address into an account could prepare it for someone else. People whose address is not verified link the provider on their Security page instead.

A **super-admin** is never linked by email, because an organisation's admins choose the provider and a super-admin's rights reach further. A super-admin links on their own Security page.

An account created this way has no password. Set one on the **Users** page if the person should also be able to sign in with it.

**Linked accounts** on the provider's card lists who is linked, with **Unlink**. Unlinking, deleting the provider and disabling it all end the sessions opened through it. They do not delete accounts: **to remove someone's access, delete their account**, because an unlinked account can be linked again at the next sign-in. Someone who is only blocked at the provider keeps their open session until it ends (`SESSION_LIFETIME`, 24 hours at most).

Changing the issuer or the client ID needs the client secret again and removes that provider's links.

## Single sign-on only

Untick **Allow password and passkey sign-in** to make a provider the only way in. Then:

- passwords and passkeys are refused for everyone in the organisation **except super-admins**, whose form stays on the sign-in page under **Super-admin sign-in**, so a broken provider cannot lock the server's owner out;
- you must have linked your own account first;
- people who are signed in stay signed in, and API keys keep working;
- while no provider is enabled, passwords work again.

## Second step

By default ROXIPAM trusts the provider's own two-factor check. It still asks for a code when a first sign-in links an account that has an authenticator app or email codes, and always from super-admins who have one.

Two switches ask for more. Both use the same second step (authenticator app, passkey or, if allowed, email codes) and the same page to set it up:

| Switch | Who it covers | Days to set it up |
|---|---|---|
| **Settings > Sign-in Policy > [Require two-factor sign-in](account-security.md#require-two-factor-sign-in)** | The accounts the policy names, however they sign in. Single sign-on counts as one step, like a password. | As set in the policy. |
| **Ask for a second step after single sign-on**, on the provider | Everyone who signs in through this provider, whatever the policy says. | None. |

What people see after the provider sends them back:

- **They have an authenticator app or email codes:** they enter a code.
- **They only have a passkey:** they confirm with it, also when only single sign-on is allowed.
- **They have none:** they land on **Add a second step** and can use nothing else until it is done. The first 5 minutes after signing in need no password; after that they sign out and in again.

Whether email codes count is one setting for both, in **Sign-in Policy**. Turning either switch on ends open sessions of people who have a second step and did not use it.

## Your own account

**Security > Single sign-on** lists the providers. **Link** asks for your password, sends you to the provider and brings you back. **Unlink** is refused when it is your only way to sign in.

If your account has no password (or passwords are off), sensitive changes such as adding a passkey are confirmed at the provider instead: ROXIPAM accepts a sign-in from the last 5 minutes, and otherwise sends you there first.

## When it does not work

The sign-in page says little on purpose. The reason is in the **Audit log**, as `auth.sso_failed`:

| Reason | What to do |
|---|---|
| `provider` | The provider could not be reached or answered something unexpected. Press **Test**; the entry's detail says more. |
| `code_refused` | The provider refused the exchange. `invalid_client` means the client ID or secret is wrong. |
| `state` | The sign-in took over 10 minutes, was reopened, or started in another browser or on another domain. Start again. |
| `email_unverified` | The provider did not mark the address as verified, or sent none. For Microsoft see [above](#set-up-a-provider). |
| `domain_not_allowed` | The address is not in the allowed domains. |
| `not_linked` | No account has this address, and creating accounts is off. |
| `link_first` | An account has this address but may not be linked automatically. The detail says why; the person signs in as before and links on their Security page. |
| `token_*` | The provider's answer failed a check: `token_audience` (another client ID), `token_issuer` (another issuer), `token_expired` or `token_time` (check both servers' clocks). |

An error page **at the provider** about the redirect address means the callback address is not registered there exactly as shown.

If everyone is locked out, a super-admin can sign in with a password. The [command line](../reference/cli.md) can reset a password when no super-admin can get in either.

## How it is protected

- Authorization code flow with PKCE (S256), and a single-use state and nonce bound to the browser, provider and organisation for 10 minutes.
- ID tokens must be signed with RS256, PS256 or ES256 by a key the provider publishes. Issuer, audience, authorised party, nonce and times are checked. Unsigned and HMAC tokens are refused.
- Client secrets are encrypted with `DEPLOY_SECRET_KEY`, bound to the organisation, provider, issuer and client ID, and never shown again.
- ROXIPAM contacts providers over HTTPS only, on public addresses only, checks every address it connects to, and never follows redirects.
- Answers that fail verification lock the client address for 15 minutes after 20 tries.
- Everything is audited: `auth.login` with method `sso:<name>`, `auth.sso_failed`, `auth.sso_linked`, `auth.sso_unlinked`, `auth.sso_provisioned`, `auth.login_sso_only` (a right password refused because only single sign-on is allowed), and `settings_sso.*` for changes to the settings.
- Moving a user to another organisation, or making them a super-admin, removes their links.
