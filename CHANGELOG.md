# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- SECURITY.md with the vulnerability reporting policy: private
  reporting through the repository Security tab, latest release only.

## [0.5.0] - 2026-12-22

### Added

- More fingerprint rules: platforms by response header (Cloudflare,
  Amazon CloudFront, Vercel, Netlify), back ends by session-cookie name
  (Laravel, PHP, Java, Express, ASP.NET), and frameworks by runtime
  globals and asset paths (WooCommerce, Nuxt, SvelteKit, Gatsby, Remix,
  Magento, Angular with its version).

### Changed

- The repository moved to the scanitsec organization. The installer,
  the `update` command, the SARIF export URI, the HTTP user agent and
  the Go module path now point to scanitsec/webcheck instead
  of relying on the old address redirecting.

### Fixed

- `update` now follows the full redirect chain when checking the
  latest release, so a future repository move cannot break it the way
  this one broke older builds. Installs from before the move need the
  install one-liner re-run once; no uninstall, and history is kept.
- Fingerprint false positives: bare product names in page text no
  longer count as stack markers ("revue" is not Vue.js, an astronaut is
  not Astro), and the generator meta tag is now read in either
  attribute order.

## [0.4.1] - 2026-12-16

### Fixed

- `update` no longer uses the rate-limited GitHub API to find the latest release.

## [0.4.0] - 2026-12-15

### Changed

- The `--tui` dashboard is now a full-screen Charm interface (Bubble Tea, Lip Gloss, Huh): arrow-key and vim navigation through findings with explanations, and an export form with all six formats.

### Added

- `scanit-web-check update` self-update: downloads the latest release for your platform, verifies its SHA-256 checksum and replaces the running binary in place.

## [0.3.0] - 2026-12-15

### Added

- `--tui` interactive dashboard: coloured score bar, findings grouped
  failures first, and an export menu.
- `--export csv|json|txt` with optional `--output`, writing
  `scanit-<host>-<date>.<format>` by default so scans can be shared.
- Multiple targets: positional arguments or `--file` (one per line),
  scanned in parallel with `--concurrency`, worst-first summary table
  and single-file batch exports.
- `--baseline` diff against a previous JSON export: score movement, new
  failures and fixed findings per target, regression exits with code 3.
- `--quiet` for cron: prints only regressions, or failing targets when
  no baseline is given.
- `--history` saves scans under `~/.scanit/history/<host>/` and the
  `history <domain>` command lists the score over time.
- Redirect chain analysis with HTTPS downgrade detection and an HTTP to
  HTTPS upgrade probe.
- Detailed TLS checks: weak ciphers, self-signed certificates, hostname
  mismatch and unverified chains.
- DKIM on common selectors, MTA-STS, CAA and DNSSEC validation, closing
  the email and DNS block.
- Technology fingerprint from headers and page markers.
- `--active` exposed-file probing (.env, .git/config, backups,
  phpinfo.php, .DS_Store), opt-in with an authorization warning.
- HTML, SARIF and JUnit exports for clients, GitHub Code Scanning and CI.

## [0.2.0] - 2026-12-15

### Added

- `--fail-under N` flag for CI gates: exits with code 3 when the score is
  below the threshold, distinct from runtime (1) and usage (2) errors.
- `install.sh` one-line installer and `scripts/build-release.sh`, which
  cross-compiles release tarballs (macOS, Linux, Windows) with SHA-256
  checksums, so users do not need Go installed.

## [0.1.0] - 2026-12-15

### Added

- Initial CLI: checks a domain or URL and prints a scored report in text
  or JSON (`--json`), with `--timeout` and `--version`.
- Transport checks: HTTPS, TLS version and certificate expiry.
- Header checks: HSTS, CSP, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, clickjacking protection and version disclosure.
- Cookie flag checks: `Secure`, `HttpOnly` and explicit `SameSite`.
- DNS email authentication checks: SPF and DMARC presence and weak
  policies.
- Score from 0 to 100 with an A-F grade, weighted by finding severity.
- Unit tests with local HTTP/TLS test servers and fake DNS lookups.
