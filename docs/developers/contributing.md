# Contributing

This page is for anyone who wants to change ROXIPAM's code or documentation: how changes get in, the style to follow, what to run before you ask for a review, and how to report a security problem.

## How changes get in

All work happens on branches and lands on `main` through a pull request on GitHub.

1. **Start from an up-to-date `main`.**

   ```bash
   git switch main && git pull
   git switch -c exposure-bulk-export
   ```

   Name the branch after what it does. One topic per branch: a bug fix, a feature, or a docs change, not all three.
2. **Make the change**, with tests and docs in the same branch (see below).
3. **Run the checks** that cover what you touched ([below](#before-you-open-a-pull-request)).
4. **Open a pull request against `main`.** Describe what changed and why, how you tested it (which checks, on which MariaDB version), and anything an operator must know when upgrading (a slow migration, a new `.env` setting, a service that needs a restart).
5. **Review.** Address the comments with new commits on the same branch.
6. **Merge.** Pull requests are squash-merged, so the pull request title becomes the commit message on `main`. Write it as a short summary of the change, optionally prefixed with the area, like the existing history: `Exposure: bulk acknowledge and accept as intended`, `Multi-tenancy phase 5: shared scanner nodes`.

There is no CI in the repository at the moment (no `.github/` workflows), so the checks only run when someone runs them. Say in the pull request which ones you ran.

Never commit `.env`, database dumps, real IP addresses, host names, customer names or credentials. Examples in code, tests and docs use the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`, names under `example.com` / `example.net`, and made-up tenants such as "Acme Hosting" or "Globex Labs".

## Code style

There is no formatter or linter configured beyond the checks below, so the rule is: **match the code around you.** Concretely, the existing code:

- uses 4-space indentation, one `final class` per file under the `App\` namespace in `src/` (PSR-4), and `declare(strict_types=1);` in newer files (older controllers lack it; add it to new files);
- keeps controllers thin: permission check, input, `Scoped::findOr404()`, SQL, `Audit::log()`, `Http::json()`. Logic shared by several controllers lives in `src/Support/` or `src/Scanner/`;
- writes SQL by hand with `?` placeholders (never string-concatenated values) and `tenant_id = @tenant` on every tenant table ([Tenant guard](tenant-guard.md));
- puts a short docblock on a class or a non-obvious method to say *why* it exists or what contract it keeps, and otherwise **no inline comments**. Add one only where the code cannot say it itself (a workaround, an external quirk);
- uses plain JavaScript in `public/assets/pages/<page>.js`, one script per page, with shared helpers in `public/assets/app.js`. No build step and no framework;
- writes user-facing messages as plain sentences (`'Tag already exists'`, `'You do not have permission to write tags.'`).

Keep changes focused. Do not reformat or rename code you are not otherwise changing; it hides the real change in the diff.

Never weaken a test to make it pass. If a check fails, fix the code, or explain in the pull request why the check itself was wrong.

## Before you open a pull request

Run at least the checks that cover your change. [Testing](testing.md#which-checks-to-run) has the full table; the short version:

```bash
# Always
find . -path ./vendor -prune -o -name '*.php' -print0 | xargs -0 -n1 php -l | grep -v '^No syntax errors'
php tests/tenant-sql-lint.php

# Changed JavaScript
for f in public/assets/*.js public/assets/pages/*.js; do node --check "$f" || echo "FAIL $f"; done

# Changed shell scripts
bash -n install.sh && shellcheck install.sh scripts/*.sh

# Changed SQL, routes, controllers or daemons
scripts/check-tenant-isolation.sh

# Changed the schema or the migrator
scripts/check-fresh-install.sh && scripts/check-tenancy-migration.sh

# Changed bin/tenant.php or the tenant mover
scripts/check-acme-split.sh
```

All of them together take about three minutes. Also try the change in a browser on a [local install](local-dev.md): the checks prove isolation and migrations, not that a page looks right.

Checklists for the two riskiest kinds of change:

- New route or table: [Tenant guard checklist](tenant-guard.md#checklist).
- Schema change: [Migrations checklist](migrations.md#checklist-for-a-schema-change).

## Documentation

The documentation lives in `docs/` as Markdown, and the same files are shown inside the app under `/help`. So:

- **Update the docs in the same pull request** as the change they describe: a new setting goes into [Configuration](../reference/configuration.md), a new CLI option into [CLI](../reference/cli.md), a new permission into [Permissions](../reference/permissions.md), a new page or button into the matching guide.
- **Use relative links** between pages (`../guides/tenants.md#super-admins`, `testing.md`), never absolute GitHub URLs or `/docs/...` paths. Relative links work on GitHub, in a checkout, and in the in-app help.
- Start each page with an H1 title and one or two lines saying what the page is for. Write for someone who runs servers but is not a developer: plain words, jargon explained the first time, user-facing content first and developer details in a section at the end.
- Diagrams use Mermaid in a ` ```mermaid ` block.
- Screenshots and GIFs go in `docs/assets/` as PNG or GIF. Take them from a demo install with example data only.
- No emojis.

The index of all pages is [docs/index.md](../index.md).

## Reporting a security problem

**Do not open a public issue or pull request for a vulnerability.** Report it privately to the maintainers, through GitHub's private vulnerability reporting on the repository (the "Report a vulnerability" button under the Security tab) if it is enabled, or by contacting a maintainer directly. Include what is affected, how to reproduce it, and what an attacker could do with it.

Cross-tenant access (one organisation seeing or changing another's data) is always treated as a security problem. If you find one, a reproducible case in the style of `tests/tenant-isolation.php` is the most useful report.

## License

ROXIPAM is declared as MIT-licensed in `composer.json` (`"license": "MIT"`). By contributing you agree that your contribution is released under the same license.

The repository does not currently contain a `LICENSE` file with the license text.
