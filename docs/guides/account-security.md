# Account security: password managers, authenticator apps and passkeys

This guide covers how you sign in to ROXIPAM and how to protect your account:

- [Password managers](#password-managers): let your password manager fill in and save your sign-in.
- [Authenticator app (TOTP)](#authenticator-app-totp): add a 6-digit code after your password.
- [Recovery codes](#recovery-codes): get back in if you lose your phone.
- [Passkeys](#passkeys): sign in with your fingerprint, face, device PIN or security key, without a password.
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

When an administrator creates an account for you, or sets a new password for you, password managers won't fill in the administrator's own password, and they suggest a new one instead. Change the password you were given on your Security page.

---

## Authenticator app (TOTP)

With an authenticator app set up, a password alone is not enough to sign in: after the password, ROXIPAM asks for a 6-digit code from your phone. The code changes every 30 seconds.

Any TOTP app works, for example 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator, Aegis or Raivo.

### Set it up

1. Open **Security** and, under **Authenticator app**, click **Set up**.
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

Under **Authenticator app**, click **Turn off** and confirm with your current password. Your recovery codes are deleted at the same time.

---

## Recovery codes

When you turn on the authenticator app, you get **10 recovery codes**. They look like `k7mq-3xtd-p9wf-h2rn`. Each one signs you in **once** in place of an authenticator code.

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
3. Follow your browser's or password manager's prompt.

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

## For administrators

### Reset a user's two-factor sign-in

Use this when someone has lost their phone and their recovery codes, or when a device was lost or stolen.

1. Open **Users**. The **2FA** column shows who has an authenticator app (**TOTP**) and how many passkeys each person has.
2. Click the lock icon on the user's row and confirm with **Reset 2FA**.

The reset removes the user's authenticator app, their recovery codes and **all** their passkeys. They can then sign in with their password alone and set everything up again. If they also lost their password, set a new one with the pencil icon (**Edit**) first.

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

So someone who knows a username can never lock its owner out from another address. The code step and passkey sign-ins work the same way (5 per account and address, 20 per address, a signal at 10 per account), with one extra limit on the code step described above. A successful sign-in clears its username-and-address count.

The address is the connection's own address. If ROXIPAM runs behind another reverse proxy or load balancer, list it in `TRUSTED_PROXIES` in `.env` (addresses or CIDRs, comma-separated) so the real client address is read from `X-Forwarded-For`; otherwise every visitor would share the proxy's address. Never list addresses you do not control: `X-Forwarded-For` is only believed from them.

### What gets logged

The audit log records every sign-in with its method (`password`, `password+totp`, `password+recovery`, `passkey`), along with:

- wrong codes (`auth.2fa_failed`), lockouts (`auth.2fa_locked`, `auth.login_locked`) and repeated failures for one account from any address (`auth.login_suspicious`, `auth.2fa_suspicious`, `auth.passkey_suspicious`);
- recovery codes used (`auth.recovery_code_used`);
- authenticator apps turned on and off (`auth.totp_enabled`, `auth.totp_disabled`);
- passkeys added, used, renamed, deleted or refused (`auth.passkey_*`).
