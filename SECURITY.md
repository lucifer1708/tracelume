# Security policy

Tracelume handles logs, credentials for data sources and security findings, so
we take vulnerabilities in it seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub:
go to the repository's **Security** tab and choose **Report a vulnerability**.

Include what you found, how to reproduce it, and the version or commit you
tested. We'll acknowledge the report within a few days, keep you updated while
we work on a fix, and credit you in the release notes unless you'd rather not
be named.

## Supported versions

Tracelume is pre-1.0. Fixes go into the latest release and `main` only.

## Scope

In scope: the server (`core/`), the web UI, the SDKs, the desktop app, and the
deployment files in `deploy/`.

Out of scope: the example shop in `examples/shop/` and the helpers in `tools/`,
which are deliberately insecure test fixtures. Don't run them on a network you
don't control.
