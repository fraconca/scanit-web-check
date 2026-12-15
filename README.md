# scanit-web-check

A small Go CLI that reports the **public security posture** of a website:
response headers, cookie flags, TLS and DNS email authentication.

It only reads what any visitor can see. It does not probe ports, fuzz
paths or attempt to exploit the target, so it is safe to run against
sites you operate and useful as a first-pass check before a deeper audit.

Built by [SCANNIT](https://scanit.com.br), cybersecurity applications,
network security, monitoring and defense of servers and networks.

## Usage

```bash
# No Go required: prebuilt binary for macOS and Linux
curl -fsSL https://raw.githubusercontent.com/fraconca/scanit-web-check/main/install.sh | sh

# Or with Go installed
go install github.com/fraconca/scanit-web-check/cmd/scanit-web-check@latest

scanit-web-check example.com
scanit-web-check --json https://example.com
scanit-web-check --timeout 5s example.com
scanit-web-check --fail-under 80 example.com
scanit-web-check --tui example.com
scanit-web-check --export csv example.com
scanit-web-check --file clientes.txt --export csv
scanit-web-check --baseline last.json --quiet --file clientes.txt
scanit-web-check --history example.com
scanit-web-check history example.com
scanit-web-check --active example.com
scanit-web-check --export html example.com
```

Example output:

```text
scanit-web-check: https://example.com
Status: 200   Score: 38/100   Grade: F

[FAIL] medium Strict-Transport-Security (HSTS) missing
       Browsers may still try plain HTTP first, which allows downgrade attacks...
[FAIL] medium Content-Security-Policy (CSP) missing
       No CSP limits where scripts and resources may load from...
[PASS] info   TLS version: TLS 1.3
       Modern TLS version negotiated.
```

## What it checks

- **Transport**: HTTPS, negotiated TLS version, certificate expiry.
- **Headers**: HSTS, Content-Security-Policy (including `unsafe-inline`
  scripts), X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
  clickjacking protection (X-Frame-Options or CSP `frame-ancestors`) and
  version disclosure in `Server` / `X-Powered-By`.
- **Cookies**: `Secure`, `HttpOnly` and explicit `SameSite` per cookie.
- **Redirects**: full chain, HTTPS-to-HTTP downgrade, and whether plain
  HTTP redirects to HTTPS at all.
- **TLS detail**: weak ciphers, self-signed certificates, hostname
  mismatch and unverified chains, on top of version and expiry.
- **DNS email authentication**: SPF presence and permissive `+all`/`?all`,
  DMARC presence and monitoring-only `p=none` policies, DKIM on common
  selectors, MTA-STS, CAA and DNSSEC validation.
- **Fingerprint**: stack markers from headers and page source, to
  cross-check versions against known CVEs.
- **Exposed files (opt-in)**: `--active` probes `/.env`, `/.git/config`,
  config backups, `backup.zip`, `phpinfo.php` and `.DS_Store`. This is
  active testing: only run it on sites you own or may test.

For CI gates, `--fail-under N` exits with code 3 when the score is below
`N` (1 is a runtime error, 2 is a usage error), so a pipeline can block a
deploy that drops the public posture under an agreed floor.

For a human at a terminal, `--tui` shows a coloured dashboard with the
score bar and findings grouped failures first, plus a menu to export the
scan. Exports also work headless: `--export csv|json|txt|html|sarif|junit` writes
`scanit-<host>-<date>.<format>` in the current directory, or the path
given by `--output`, so a scan can be shared or archived. The CSV has one
row per finding with the scan context on every row. HTML is a standalone
SCANNIT-branded page to send a client, SARIF feeds GitHub Code Scanning
and JUnit feeds CI test reporters.

Checking several sites at once: pass multiple targets or `--file
clientes.txt` (one per line, `#` comments allowed). Scans run in parallel
(`--concurrency`, default 5), a worst-first summary table comes first,
and exports hold every target in one file. `--baseline last.json`
compares against a previous JSON export and shows score movement, new
failures and fixed ones per target; a regression exits with code 3.
`--quiet` prints only regressions, which makes the pair cron-friendly.
`--history` saves each scan under `~/.scanit/history/<host>/`, and
`scanit-web-check history <domain>` lists the score over time.

Findings are scored 0-100 with an A-F grade. Failed findings deduct points
by severity: high 25, medium 10, low 4. The score is a triage signal, not
a compliance verdict: a missing header on a static page and on a banking
app do not carry the same risk.

## Development

No third-party dependencies. Go 1.22 or newer.

```bash
go test ./...
go vet ./...
go run ./cmd/scanit-web-check example.com
```

## Roadmap

- Redirect chain analysis (HTTP to HTTPS, downgrade hops).
- TLS certificate chain and hostname details.
- DKIM selector probing for common selectors.
- Multiple targets from a file, for fleet checks.

## License

MIT. See [LICENSE](LICENSE).
