# scanit-web-check

A small Go CLI that checks the **public security posture** of a website and
turns it into a scored, shareable report: security headers, cookie flags,
TLS, redirect behaviour, DNS email authentication and more.

Built by [SCANNIT](https://scanit.com.br). The checks use only the Go
standard library; the terminal UI uses the Charm stack. No telemetry,
no account.

By default it only reads what any visitor can see. It does not probe
ports, fuzz paths or try to exploit the target. The single exception is
the opt-in `--active` mode, described below, which you should only run on
sites you own or are authorized to test.

## Install

One line, no Go required (macOS and Linux). The installer detects your OS
and architecture, downloads the release binary, verifies its SHA-256
checksum and installs it to `~/.local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/scanitsec/scanit-web-checks/main/install.sh | sh
```

Options: pin a version with `VERSION=v0.2.0`, or choose the destination
with `INSTALL_DIR=/usr/local/bin`. If the destination is not on your
`PATH`, the installer tells you the line to add to your shell profile.

With Go installed:

```bash
go install github.com/scanitsec/scanit-web-checks/cmd/scanit-web-check@latest
```

Note that `go install` puts the binary in `~/go/bin`, which is not on the
default `PATH` on macOS. If you get `command not found`, add it:

```bash
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Windows binaries are on the
[releases page](https://github.com/scanitsec/scanit-web-checks/releases).

## Quick start

```bash
scanit-web-check example.com
```

A bare domain defaults to HTTPS. Full URLs work too. Example output:

```text
scanit-web-check: https://example.com
Status: 200   Score: 38/100   Grade: F   Checked: 2026-12-15T10:24:07Z

[FAIL] medium Strict-Transport-Security (HSTS) missing
       Browsers may still try plain HTTP first, which allows downgrade attacks...
[FAIL] medium Content-Security-Policy (CSP) missing
       No CSP limits where scripts and resources may load from...
[PASS] info   TLS version: TLS 1.3
       Modern TLS version negotiated.
```

Failures come first, worst severity first, each with a plain-language
explanation of why it matters and what to change.

## Updating

```bash
scanit-web-check update
```

Downloads the latest release for your platform, verifies its SHA-256
checksum and replaces the binary in place. Re-running the install
one-liner does the same thing.

Installed earlier, when this repository lived under a personal account?
No uninstall is needed: the binary name, its install location and your
`~/.scanit` history are unchanged. Re-run the install one-liner above
once to land on a build that points at the current repository; the
`update` command in those older builds cannot follow the move on its
own. From then on, `scanit-web-check update` works as usual. If an old
copy still shadows the new one, `which -a scanit-web-check` shows every
copy on your `PATH`.

## Interactive dashboard

```bash
scanit-web-check --tui example.com
```

A full-screen dashboard built with the Charm stack (Bubble Tea, Lip
Gloss and Huh): score bar, failures first, arrow-key or vim navigation
through every finding with its explanation, and an export form covering
all six formats without leaving the terminal. Keys: `↑`/`↓` or `j`/`k`
to move, `e` to export, `q` to quit.

## What it checks

- **Transport**: HTTPS, negotiated TLS version, certificate expiry,
  weak ciphers, self-signed certificates, hostname mismatch and
  unverified certificate chains.
- **Redirects**: the full redirect chain, HTTPS-to-HTTP downgrades, and
  whether plain HTTP redirects to HTTPS at all.
- **Headers**: HSTS (including `max-age=0`), Content-Security-Policy
  (including `unsafe-inline` scripts), X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, clickjacking protection
  (X-Frame-Options or CSP `frame-ancestors`) and version disclosure in
  `Server` / `X-Powered-By`.
- **Cookies**: `Secure`, `HttpOnly` and explicit `SameSite` per cookie.
- **DNS email authentication**: SPF presence and permissive `+all`/`?all`,
  DMARC presence and monitoring-only `p=none`, DKIM on common selectors
  (`default`, `google`, `selector1`, `selector2`, `k1`, `mail`, `s1`,
  `s2`, `dkim`, `smtp`), MTA-STS, CAA and DNSSEC validation. CAA and DS
  records are read over DNS-over-HTTPS because the standard resolver does
  not expose those record types.
- **Fingerprint**: stack markers from headers, session-cookie names and
  page source: server and generator banners, platforms (Cloudflare,
  CloudFront, Vercel, Netlify), frameworks by their runtime globals and
  asset paths (WordPress and WooCommerce, Shopify, Next.js, Nuxt,
  SvelteKit, Gatsby, Remix, Astro, React, Vue.js, Angular with its
  version, Drupal, Joomla, Magento) and back ends by session cookie
  (Laravel, PHP, Java, Express, ASP.NET). Markers are specific paths and
  globals, never bare product names, so a page that merely mentions a
  framework is not reported as running it. Versions can then be
  cross-checked against known CVEs. Informational only.
- **Exposed files (opt-in)**: with `--active`, probes `/.env`,
  `/.git/config`, `/wp-config.php.bak`, `/backup.zip`, `/phpinfo.php` and
  `/.DS_Store`, ignoring HTML catch-all routes to avoid false positives.

### Active mode warning

`--active` changes the character of the tool from passive to active
testing. Only run it against sites you own or have explicit permission to
test:

```bash
scanit-web-check --active your-own-site.example
```

## Score and grade

Findings are scored 0-100 with an A-F grade. Only failed findings deduct
points, weighted by severity: high 25, medium 10, low 4. Grades: A from
90, B from 75, C from 60, D from 40, F below that.

The score is a triage signal, not a compliance verdict: a missing header
on a static page and on a banking app do not carry the same risk. It is
most useful compared against itself over time, which is what `--baseline`
and `--history` are for.

## Exporting and sharing

Every scan can be exported to a file:

```bash
scanit-web-check --export csv example.com
scanit-web-check --export html --output report.html example.com
```

Without `--output`, the file is named `scanit-<host>-<date>.<format>` in
the current directory. Formats:

| Format | Use it for |
|---|---|
| `csv` | Spreadsheets. One row per finding, scan context on every row. |
| `json` | Tooling and baselines. The full report, machine readable. |
| `txt` | The plain text report, for tickets and email. |
| `html` | A standalone SCANNIT-branded page to send a client. Single file, no external assets. |
| `sarif` | GitHub Code Scanning (SARIF 2.1.0). |
| `junit` | CI test reporters (JUnit XML). |

`--json` prints JSON to stdout instead of writing a file.

## Checking many sites at once

Pass several targets, or a file with one target per line (`#` comments
allowed):

```bash
scanit-web-check example.com scanit.com.br
scanit-web-check --file clientes.txt --export csv
```

Scans run in parallel (`--concurrency`, default 5). A summary table
sorted worst score first comes before the full reports, and exports hold
every target in a single file. One target failing does not sink the
batch: the others still report, and the final exit code is 1.

```text
TARGET                                    SCORE GRADE  FAILED
https://example.com                          38     F       8
https://scanit.com.br                        48     D       7
```

## Baseline diff: what changed since last time

Export a scan today, compare against it next week:

```bash
scanit-web-check --export json --output baseline.json --file clientes.txt
# a week later
scanit-web-check --baseline baseline.json --file clientes.txt
```

The diff shows score movement, new failures, fixed findings and failures
that persist, per target, matched by host. The baseline file may hold a
single report or a batch array, exactly as `--export json` writes it. A
regression, meaning a score drop or a new failure, exits with code 3.

## Monitoring with cron

`--quiet` prints only regressions when a baseline is given, or only the
targets with failing checks when it is not. Silence means nothing got
worse, which makes it cron-friendly:

```cron
# Every Monday at 8h, mail me only if a client site regressed
0 8 * * 1 scanit-web-check --baseline ~/clientes-baseline.json --quiet --file ~/clientes.txt
```

Combine with `--fail-under` to also alert on an absolute floor.

## History

Save every scan locally and watch the score move:

```bash
scanit-web-check --history example.com
scanit-web-check history example.com
```

Scans are stored as dated JSON under `~/.scanit/history/<host>/`, no
database, easy to inspect or delete. Set `SCANIT_HOME` to move the store.

## CI gate

`--fail-under N` exits with code 3 when the score is below `N`, so a
pipeline can block a deploy that drops the public posture under an
agreed floor:

```bash
scanit-web-check --fail-under 80 https://staging.example.com
```

In GitHub Actions:

```yaml
- name: Security posture gate
  run: |
    curl -fsSL https://raw.githubusercontent.com/scanitsec/scanit-web-checks/main/install.sh | sh
    ~/.local/bin/scanit-web-check --fail-under 80 https://staging.example.com
```

For GitHub Code Scanning, export SARIF and upload it with the standard
`upload-sarif` action.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed, no gate tripped. |
| 1 | Runtime error, or at least one target in a batch failed. |
| 2 | Usage error: bad flag, bad format, no target. |
| 3 | Score below `--fail-under`, or a regression against `--baseline`. |

Keeping 3 distinct from 1 lets CI tell "the site got worse" apart from
"the tool broke".

## All flags

```text
--active            also probe classic exposed files; only on sites you own or may test
--baseline string   compare against a previous --export json file and show the diff
--concurrency int   parallel scans when checking multiple targets (default 5)
--export string     export the scan to a file: csv, json, txt, html, sarif or junit
--fail-under int    exit with code 3 when the score is below this threshold (0-100)
--file string       read targets from a file, one per line, # comments allowed
--history           save each scan under ~/.scanit/history/<host>/
--json              print the report as JSON
--output string     export destination path
--quiet             only print regressions or failing targets, for cron
--timeout duration  request timeout (default 10s)
--tui               interactive dashboard with export menu (single target)
--version           print version and exit
```

Two subcommands: `scanit-web-check history <domain>` and
`scanit-web-check update`.

## Development

Go 1.22 or newer. The only dependencies are the Charm libraries
(Bubble Tea, Lip Gloss, Huh) for the terminal UI.

```bash
go test ./...
go vet ./...
go run ./cmd/scanit-web-check example.com
```

Layout: `internal/check` runs the checks, `internal/report` renders and
exports (text, JSON, CSV, HTML, SARIF, JUnit, batch summary, baseline
diff, history), `cmd/scanit-web-check` is the CLI and dashboard.
`scripts/build-release.sh` cross-compiles the release binaries for
macOS, Linux and Windows with SHA-256 checksums.

## Roadmap

- Compare-tag and release automation in CI once workflow permissions allow.
- Version-to-CVE matching for fingerprinted stacks.
- Authenticated checks for staging environments.

## Support

Bugs and feature requests go to the
[issue tracker](https://github.com/scanitsec/scanit-web-checks/issues)
of this repository.

## License

MIT. Built by [SCANNIT](https://scanit.com.br), cybersecurity and network
defense.
