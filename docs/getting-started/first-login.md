# First login and the setup page

What happens the first time you open ROXIPAM in a browser, how the first admin account is created, and how to find your way around afterwards.

## If you used the installer

The [installer](install.md) already created your admin account and printed its username and password at the end of the run. Open the URL it printed (for example `https://ipam.example.com`) and sign in. Skip to [Finding your way around](#finding-your-way-around).

The password the installer generates is shown only during that run and is not stored anywhere. Put it in your password manager right away. If you lost it, see [Locked out](#locked-out).

## If you installed by hand or with Docker: the `/setup` page

A fresh install has **no accounts at all** (there is no default `admin/admin`). Until the first admin exists, every page sends you to `/setup`.

![The first-run setup page](../assets/setup.png)

Fill in:

| Field | What to enter |
|---|---|
| **Setup token** | Only shown when `SETUP_TOKEN` is set in `.env`. Type that value. |
| **Organisation name** | Your company, team or homelab name. It becomes the first *tenant* (see [Tenants](../guides/tenants.md)); you can rename it later. |
| **Username** | Letters, digits and `_ . @ -`, up to 64 characters. |
| **Email** | Optional. |
| **Password** | At least 8 characters, typed twice. |

Press **Create admin and sign in**. ROXIPAM creates your organisation with its default settings, tags and exposure rules, the built-in `local` scanner (the server itself), and your account, which is an admin and a **super-admin** (it can manage every tenant on the install). Then the setup page locks itself for good.

> **Do this straight away on a public server.** Whoever reaches `/setup` first becomes the admin. If the server is on the internet before you are ready, set `SETUP_TOKEN=some-long-random-value` in `.env` first; the form then asks for it.

## Signing in

Go to `/login` (any page sends you there when you are signed out). After five wrong passwords for the same username from the same address (or 30 from that address for any usernames) within 15 minutes, sign-in is paused there for 15 minutes. Failures from somewhere else never lock you out; see [Failed sign-ins](../guides/account-security.md#failed-sign-ins).

A wrong password, an unknown user, and a user who belongs to a different organisation than the address you are on all get the same "Invalid credentials" message, on purpose. If you run several tenants, sign in on your own tenant's domain. See [Tenants and super-admins](../guides/tenants.md).

For passkeys, two-factor codes and password managers, see [Account security](../guides/account-security.md).

## Finding your way around

![The dashboard](../assets/dashboard.png)

- **Sidebar (left):** the main pages. What you see depends on your role.
  - **Dashboard:** usage of every subnet, IP status counts, recent changes and the health of the scanners.
  - **Subnets:** your IP ranges and pools. Start here.
  - **Scan:** run a network scan and see recent scans.
  - **Groups:** your own groupings of IPs (a customer, a rack, a project).
  - **Exposure:** what answers from the internet that should not.
  - **History:** what changed on which IP and when.
  - **Alerts:** notifications.
  - **Settings:** scanning, automation, ping monitor, RIPE Atlas, notification grouping and delivery (email, webhook), custom port names.
  - **Administration:** Users, Permissions, Tags, Audit Log, Scanners, Virtualizor, Branding.
  - **Platform** (super-admins only): Tenants, Domains, Super-admins, System.
  - **Help:** this documentation, inside the app.
- **Top bar:** the search box (press `Ctrl K`) finds IPs, hostnames and subnets; the bell shows unread notifications; super-admins also get a tenant switcher.
- **Your account:** the person-with-shield icon next to your name (bottom left) opens **Security**: change your password, add an authenticator app or passkeys. See [Account security](../guides/account-security.md).
- **Phones:** the sidebar folds away behind the menu button in the top-left corner.

![ROXIPAM on a phone](../assets/phone-dashboard.png)

## Locked out

- **Forgot the admin password:** on the server, as the app user, pipe a new password into `bin/create-admin.php` with the account's username. The account gets the new password and the admin role back:

  ```bash
  cd /var/www/ipam
  read -rs NEWPASS && printf '%s\n' "$NEWPASS" | sudo -u www-data php bin/create-admin.php admin
  ```

  The installer can do the same on a re-run (see [Upgrading with the installer](../operations/upgrading-with-installer.md)). Details: [CLI reference](../reference/cli.md).
- **Another admin forgot theirs:** an admin can set a new password for them on the **Users** page.

## Security checklist

- There is no default account. Create the admin as soon as the app is reachable, or set `SETUP_TOKEN` first.
- Serve it over HTTPS (the installer gets a Let's Encrypt certificate when you give it a domain).
- The scan worker only needs raw-socket rights for nmap (or `CAP_NET_RAW` for ping), never root for the web app.
- Keep `.env` private (mode 640, owned `root:www-data`) and out of version control. Only `public/` is served; dotfiles are denied.
- Keep `DEPLOY_SECRET_KEY` backed up separately from database dumps.

## Next

[Run your first scan](first-scan.md).
