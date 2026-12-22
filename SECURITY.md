# Security Policy

## Supported versions

Only the latest release of scanit-web-check receives security fixes.
Please update before reporting: run `scanit-web-check update`, or re-run
the install one-liner from the README.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability.

Use GitHub's private vulnerability reporting for this repository:
open the **Security** tab and choose **Report a vulnerability**.
That keeps the report private between you and ScanitSEC until a fix
is available.

Include what you can: the version (`scanit-web-check --version`),
the command you ran, and a minimal way to reproduce the problem.
Please do not include credentials, tokens or data from third-party
sites in the report.

## Scope

This policy covers the scanit-web-check CLI itself: the binary, the
installer and the update mechanism. Findings that a scan reports
about a third-party website belong to that website's owner, not to
this repository.
