# Account security: password managers, second steps, sessions and API keys

This guide covers how you sign in to ROXIPAM and how to protect your account:

- [Password managers](#password-managers): let your password manager fill in and save your sign-in.
- [Authenticator app (TOTP)](#authenticator-app-totp): add a 6-digit code after your password.
- [Recovery codes](#recovery-codes): get back in if you lose your phone.
- [Passkeys](#passkeys): sign in with your fingerprint, face, device PIN or security key, without a password.
- [Email address and email codes](#email-address-and-email-codes): confirm your address, and get a 6-digit code by email after your password when you have no authenticator app or passkey.
- [Single sign-on](single-sign-on.md#your-own-account): sign in with Google, Microsoft, GitHub or your organisation's own provider, when an administrator has set one up.
- [Signed-in sessions](#signed-in-sessions): see where you are signed in and sign out the rest.
- [API keys](#api-keys): let a script use the API as you.
- [Require two-factor sign-in](#require-two-factor-sign-in): make a second step mandatory for your organisation.
- [For administrators](#for-administrators): reset a user's two-factor sign-in, from the Users page or the command line.

Everything is on your **Security** page. To open it, click the shield icon next to your name at the bottom of the sidebar, or go to `/security`.

The examples below use made-up names and domains (`sam`, `ipam.example.com`, `ipam.example.net`).

---

## Password managers

The sign-in page is a plain HTML form, so 1Password, Bitwarden, KeePassXC, and the password managers built into Chrome, Edge, Firefox and Safari can all work with it:

- **Filling in.** Your username and password are filled in, or offered, as soon as you open the sign-in page.
- **Saving.** After your first successful sign-in, your password manager offers to save the password.
- **Authenticator codes.** On the code step, managers that store TOTP codes (1Password, Bitwarden, and others) can fill the code in too. Phones also offer codes from text messages or other apps there.
- **Changing your password.** On the Security page, a password manager can suggest a strong new password and then update the saved entry. Some managers have a "Change password" button that opens this form directly: it goes to `/.well-known/change-password`, which brings you to the right place.

![The sign-in page with the username filled in and the "Sign in with a passkey" button](../assets/account-security/sign-in.png)

> **Each domain is a separate site.** If your organisation uses its own domain (for example `ipam.example.com`), your password manager saves the password for that domain. Sign in on your organisation's domain. On another organisation's domain, your account gets "Invalid credentials".

Changing your password on the Security page signs out every other browser and device where you were signed in; the one you used stays signed in. A sign-in lasts at most 24 hours (the server's `SESSION_LIFETIME`, or the shorter limit your organisation set in its [sign-in policy](#require-two-factor-sign-in)), however much you use it, after which you sign in again.

When an administrator creates an account for you, or sets a new password for you, password managers won't fill in the administrator's own password, and they suggest a new one instead. Change the password you were given on your Security page.

---

## Authenticator app (TOTP)

With an authenticator app set up, a password alone is not enough to sign in: after the password, ROXIPAM asks for a 6-digit code from your phone. The code changes every 30 seconds.

Any TOTP app works, for example 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator, Aegis or Raivo.

### Set it up

1. Open **Security** and, under **Authenticator app**, click **Set up**, and confirm with your current password.
2. Scan the QR code with your app. If you can't scan it, type the key shown next to it into your app instead. Choose "time-based" if the app asks.
3. Enter the 6-digit code your app shows, then click **Verify and turn on**.
4. Save your **recovery codes** (see below). They are shown only once.

![Setting up an authenticator app: the QR code, the key to type in by hand, and the code field](../assets/account-security/authenticator-setup.png)

If the code is refused, check that your phone's clock is set automatically, then try the next code.

### Sign in with it

1. Enter your username and password as usual.
2. On the **Two-factor check** page, enter the 6-digit code from your app. The page continues by itself once the 6 digits are in.

Things to know:

- **Each code works once.** If you just used a code, wait for the next one.
- **The code step times out after 5 minutes.** If it does, enter your password again.
- **Too many wrong codes pause the code step for 15 minutes.** After 5 wrong codes from the same address, even the right code is refused there until the lock ends. Other addresses are not locked by it, but 50 wrong codes for one account from anywhere lock its code step everywhere for 15 minutes (only someone who knows the password can get this far). Your administrators can see these attempts in the audit log. See [Failed sign-ins](#failed-sign-ins).

### Turn it off

Under **Authenticator app**, click **Turn off** and confirm with your current password. Your recovery codes are deleted at the same time. If your organisation requires two-factor sign-in and this was your last second step, you are asked to set up another one straight away.

---

## Recovery codes

When you turn on the authenticator app or email codes, you get **10 recovery codes**. They look like `k7mq-3xtd-p9wf-h2rn`. Each one signs you in **once** in place of an authenticator or email code.

- Store them somewhere safe and separate from your phone, such as your password manager, or printed and kept in a drawer. Use **Copy** or **Download** when they are shown.
- They are shown **only once**. ROXIPAM only keeps a one-way fingerprint of each code, so nobody can show them to you again, administrators included.
- The Security page shows how many are left. When you get low, click **New recovery codes** and confirm with your password. Your old codes then stop working.

### I lost my phone

1. Sign in with your username and password.
2. On the **Two-factor check** page, click **Lost your phone? Use a recovery code** and enter one of your codes. Capitals, spaces and dashes don't matter.
3. Once you are in, open **Security**, click **Turn off** under **Authenticator app**, then **Set up** again with your new phone.

If you have a passkey, you can sign in with it instead: no code is needed.

If you have no recovery codes and no passkey left, ask an administrator to [reset your two-factor sign-in](#for-administrators).

---

## Passkeys

A passkey lets you sign in **without a password**. You confirm with your fingerprint, face or device PIN, or with a security key and its PIN. Your password manager or device stores it (iCloud Keychain, Google Password Manager, Windows Hello, 1Password, Bitwarden, a YubiKey).

The fingerprint, face or PIN check is required, not optional: a passkey replaces both your password and your code, so touching a key is not enough. A security key without a PIN asks you to set one when you add it.

A passkey counts as both factors: if you also have an authenticator app, you are **not** asked for a code after signing in with a passkey.

### Add a passkey

1. Open **Security** and, under **Passkeys**, click **Add a passkey**.
2. Give it a name you will recognise later, such as "Work laptop" or "YubiKey 5C".
3. Confirm with your current password. A passkey signs you in without your password, so a session left open somewhere must not be enough to add one; the same goes for an authenticator app and for API keys.
4. Follow your browser's or password manager's prompt.

You can add several passkeys, for example one on your laptop and one on a security key, as a backup.

### One passkey per domain

**A passkey only works on the domain where you created it.** The domain is shown next to each passkey.

- If you only use one domain, nothing changes for you.
- If you sign in on more than one domain, add a passkey on each one. This is mostly for platform administrators who look after several organisations: sign in on each domain and add a passkey there.

![The passkey list: one passkey for ipam.example.com and one for ipam.example.net, each with its domain and when it was last used](../assets/account-security/passkeys.png)

### Sign in with a passkey

On the sign-in page, either:

- click in the **Username** field and pick your passkey from the suggestions (supported in recent Chrome, Edge, Safari and Firefox), or
- click **Sign in with a passkey**.

If you are told "this device has no passkey for" the domain, you are either on a different domain than the one you created the passkey on, or on a device that doesn't have it. Use your password instead.

### Rename or remove a passkey

Use the pencil icon to rename a passkey, or the bin icon to delete it. After deleting it here, also delete it from your device or password manager, as it no longer works.

If a passkey shows **possible clone, delete it**, the security key reported a counter value that went backwards. That can mean the key was copied, so the sign-in was refused. Delete that passkey and add it again, or use a different key.

---

## Email address and email codes

Under **Email** on your Security page you can add your email address. ROXIPAM uses it for one thing today: sign-in codes by email, for accounts that have neither an authenticator app nor a passkey. Mail goes out through your organisation's own SMTP relay when its admins have set one up under **Settings > Mail**, and otherwise through the server's Main SMTP, which a super-admin sets up under **System** (see [Mail](../operations/mail.md)).

### Confirm your address

1. Under **Email**, type your address, click **Save address** and confirm with your current password.
2. ROXIPAM emails a link to that address. Until you open it, the address shows **Not verified** and a strip at the top of every page reminds you.
3. Open the link **in a browser where you are signed in as yourself**, then click **Confirm email address**. Signed out, the link takes you to the sign-in page first and comes back.

The rules:

- An address counts as verified only after **you**, signed in, confirm a link that was sent **to that exact address**. Opening the link is not enough on its own (so a mail scanner that follows links verifies nothing); the button press does it.
- The link works **once**, for **24 hours**, and only for the account and address it was sent for. Another account, someone in another organisation, or a signed-out visitor gets the same "This link does not work" page.
- Sending a new link (**Send the link again**) makes the earlier one stop working. You can send one a minute, and five an hour.
- Changing your address makes it unverified again, turns email codes off, and cancels any link or code sent to the old address.
- When an administrator sets or changes your address on the **Users** page, it starts unverified and you are sent a link: only you can confirm it.

ROXIPAM keeps only a one-way fingerprint of each link, never the link itself.

### Turn on email codes

Under **Email**, once your address is verified, click **Turn on** and confirm with your password. You get 10 new [recovery codes](#recovery-codes): save them.

Email codes can only be on while you have **no authenticator app and no passkey**:

- **Turn on** stays disabled, and the server refuses it, while your address is unverified, while an authenticator app is on, while you have a passkey, or while the server cannot send mail. The panel says which.
- Setting up an authenticator app or adding a passkey **turns email codes off** (your recovery codes stay). The audit log says why.

### Sign in with an emailed code

1. Sign in with your username and password.
2. ROXIPAM emails a 6-digit code to your verified address and asks for it. The page shows the address masked (`s•••@example.com`).
3. Type the code from the **latest** email.

- A code works **once**, for **10 minutes**, and only in the browser where you typed your password. Each new code replaces the one before.
- **Send a new code** is available after a minute. At most five codes are sent per 15 minutes.
- After 5 wrong tries a code stops working; send a new one. Wrong codes also count towards the same 15-minute lock as authenticator codes (see [Failed sign-ins](#failed-sign-ins)).
- No mail? Use **Use a recovery code** instead. If the server could not send the code, the page says so.

Nobody can make ROXIPAM send you a code without your password, and a wrong password looks the same whether or not an account uses email codes.

### Turn email codes off

Under **Email**, click **Turn off** and confirm with your password. Your recovery codes are deleted at the same time (unless an authenticator app still uses them).

> **Email codes are weaker than an authenticator app or a passkey**: anyone who can read your mailbox can complete your sign-in. Prefer an authenticator app or a passkey when you can.

---

## Signed-in sessions

**Signed-in sessions** on your Security page lists every browser signed in to your account: the device (worked out from what the browser says about itself, so treat it as a hint), the address it was last seen from, how it signed in, when, and when it was last active. The one you are looking at is marked **This browser**.

- **Sign out** ends one session. **Sign out all others** ends every session except this one.
- It takes effect at once: the next click or background refresh in that browser lands on the sign-in page, and an open guest console or live scan view closes within seconds.
- If you see a session you do not recognise, sign it out and then change your password.

"Last seen" is updated at most once a minute. Sessions that were already open when the server was upgraded to this version appear in the list the next time they are used.

Admins can see and end the sessions of the users of their organisation: on **Users**, click the laptop icon on the user's row. Only a super-admin can do that for a super-admin. Ending sessions is recorded in the audit log.

---

## API keys

An API key lets a script use the [API](../reference/api.md) as you, with your role, without your password or second step. The **API keys** panel on the Security page shows for people whose role has the API Keys permission (admins by default).

1. Click **New API key**, name what will use it, and confirm with your current password.
2. Copy the key. It is shown **only once**; ROXIPAM keeps a one-way fingerprint of it.
3. Send it in the `X-Api-Key` header.

The list shows every key of the organisation, whose it is, the start of the key, and when it was last used. **Revoke** stops a key at once and cannot be undone. Revoked keys stay on record: tick **Show revoked keys** to see them with when they were revoked and (on hover) by whom.

A key keeps working when its owner's sessions are signed out, when they change their password and when two-factor sign-in becomes required. When someone leaves, revoke their keys or delete their account, which ends its keys too.

---

## Require two-factor sign-in

An admin can make a second step mandatory for the organisation, under **Settings > Sign-in Policy**. It is off until you turn it on. Every organisation has its own policy, and it follows the user's own organisation.

| Setting | What it does |
|---|---|
| **Require two-factor sign-in** | **Off**, **Admins only** (the admin role, and super-admins who belong to this organisation) or **All users** (every role, custom roles included). A custom role with wide permissions is not an admin: use **All users** to cover it. |
| **Client accounts too** | With **All users**: whether accounts with the client role are covered. On by default. |
| **Email codes count as a second step** | On by default. Turn it off to accept only an authenticator app or a passkey. |
| **Days to set it up** | 0 to 30. With 0, people without a second step must set one up at their next click. Otherwise they see a reminder on every page until their time is up. The days count from when the policy started to cover them, or from when their account was created, whichever is later. |
| **Sign-in lasts (hours)** | How long anyone in the organisation stays signed in. 0 uses the server's limit; you can only make it shorter. It applies to open sessions at once. |

The panel shows how many accounts have no second step yet, and the **2FA** column on **Users** marks them **required**.

### What people see

- **No second step yet:** after their password they land on **Add a second step** and can use nothing else until they have set up an authenticator app, a passkey, or (when allowed and the server can send mail) email codes. Setting it up takes them on to the page they wanted. The API answers `403` with `two_factor_setup_required` meanwhile.
- **Has a second step, but this session was opened with the password alone:** they are signed out and sign in again with it.
- **Has only a passkey:** the password alone is refused; they sign in with the passkey, on the domain it was created on.
- **Signs in with [single sign-on](single-sign-on.md#second-step):** that counts as one step, like a password, so the same applies. A provider can also be set to ask for a second step on its own, for everyone who uses it; the **2FA** column shows only this policy.
- **Turns the last second step off:** they are taken to **Add a second step** again.

API keys are not affected, so scripts keep working. A guest console does not open for someone who still has to set up a second step.

### If someone is locked out

- **Lost phone:** a [recovery code](#recovery-codes) counts as the second step.
- **Lost passkey, or no recovery codes left:** an admin uses [Reset 2FA](#reset-a-users-two-factor-sign-in). The next sign-in with the password then asks to set up a new second step.
- **The only admin is locked out:** run `php bin/tenant.php user reset-2fa <username>` on the server (see [From the command line](#from-the-command-line)).

---

## For administrators

### Reset a user's two-factor sign-in

Use this when someone has lost their phone and their recovery codes, or when a device was lost or stolen.

1. Open **Users**. The **2FA** column shows who has an authenticator app (**TOTP**), email codes (**email**) and how many passkeys each person has. The **Email** column shows each address and whether it is verified.
2. Click the lock icon on the user's row and confirm with **Reset 2FA**.

The reset removes the user's authenticator app, their recovery codes and **all** their passkeys, and turns email codes off (their verified address stays). They can then sign in with their password alone and set everything up again (straight away, when the organisation [requires two-factor sign-in](#require-two-factor-sign-in)). If they also lost their password, set a new one with the pencil icon (**Edit**) first.

![The Users page with the 2FA column and the reset button](../assets/account-security/admin-reset-2fa.png)

Who can reset whom:

- An organisation's **admins** can reset the users of their own organisation.
- Only a **super-admin** can reset another super-admin. A super-admin first switches to the organisation that account belongs to.
- Every reset is recorded in the audit log (`auth.2fa_reset`).

### From the command line

On the server, from the ROXIPAM directory:

```sh
php bin/tenant.php user reset-2fa sam --dry-run   # show what would be removed
php bin/tenant.php user reset-2fa sam             # remove TOTP, recovery codes and passkeys
```

This works for any account, super-admins included. Use it when nobody can sign in to the web interface. It is recorded in the user's organisation's audit log and as a platform event.

### Failed sign-ins

Failed attempts are counted in three ways, each over 15 minutes:

| Count | Limit | What happens |
|---|---|---|
| One username from one address | 5 | That username is locked **at that address** for 15 minutes. |
| One address, any usernames | 30 | That address is locked for 15 minutes. |
| One username, any addresses | 10 | Nothing is locked. It is recorded (`auth.login_suspicious` in the audit log and a line in the PHP error log) and further failures for that username are answered a second later. |

An IPv6 client counts by its `/64` network (the block one subscriber normally gets), so rotating through addresses inside it changes nothing; IPv4 addresses count one by one. So someone who knows a username can never lock its owner out from another address. The code step and passkey sign-ins work the same way (5 per account and address, 20 per address, a signal at 10 per account), with one extra limit on the code step described above. A successful sign-in clears its username-and-address count.

The address is the connection's own address. If ROXIPAM runs behind another reverse proxy or load balancer, list it in `TRUSTED_PROXIES` in `.env` (addresses or CIDRs, comma-separated) so the real client address is read from `X-Forwarded-For`; otherwise every visitor would share the proxy's address. Never list addresses you do not control: `X-Forwarded-For` is only believed from them.

### What gets logged

The audit log records every sign-in with its method (`password`, `password+totp`, `password+email`, `password+recovery`, `passkey`, `sso:<name>`), along with:

- wrong codes (`auth.2fa_failed`), lockouts (`auth.2fa_locked`, `auth.login_locked`) and repeated failures for one account from any address (`auth.login_suspicious`, `auth.2fa_suspicious`, `auth.passkey_suspicious`);
- sessions signed out from a list (`auth.session_revoked`, `auth.sessions_revoked`);
- the sign-in policy: changes to it (`settings.sign_in_policy`, from and to) and passwords refused because the account has a passkey (`auth.2fa_required`);
- API keys made and revoked (`apikey.create`, `apikey.revoke`);
- recovery codes used (`auth.recovery_code_used`);
- authenticator apps turned on and off (`auth.totp_enabled`, `auth.totp_disabled`);
- email: address changes (`auth.email_changed`), links sent or not sent (`auth.email_verification_sent`, `auth.email_verification_failed`), addresses verified (`auth.email_verified`) and links that did not work (`auth.email_verify_failed`), codes sent or not sent (`auth.email_code_sent`, `auth.email_code_failed`), and email codes turned on and off (`auth.email_2fa_enabled`, `auth.email_2fa_disabled`);
- passkeys added, used, renamed, deleted or refused (`auth.passkey_*`).
- [single sign-on](single-sign-on.md#how-it-is-protected): links, refusals and accounts created (`auth.sso_*`).
