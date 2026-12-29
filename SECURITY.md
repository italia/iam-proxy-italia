# Security Policy

Report vulnerabilities privately so maintainers can fix them before public disclosure.
Maintainers handle a confirmed report as a GitHub draft security advisory.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 3.13.x  | :white_check_mark: |
| < 3.13  | :x:                |

Security fixes land on the latest release.
Upgrade to that release when a fix is published.
The matching issuer image is `ghcr.io/italia/iam-proxy-italia` with the same version tag.

## Reporting a Vulnerability

Report security vulnerabilities privately.
Use a private channel.
Public issues, pull requests, and discussions stay closed for a suspected vulnerability.

Preferred channels, in order:

1. **GitHub Private Vulnerability Reporting** on [italia/iam-proxy-italia](https://github.com/italia/iam-proxy-italia/security/advisories/new), when the repository offers the **Report a vulnerability** button.
2. **Email** to `demarcog83@gmail.com` if private reporting is unavailable or you cannot use GitHub.

Include as much of the following as you can:

- Affected component and version (git tag, commit, or image tag `ghcr.io/italia/iam-proxy-italia`).
- Steps to reproduce, or a proof of concept.
- Impact on confidentiality, integrity, or availability, and who is affected.
- Optional suggested fix.

Keep the report and any proof of concept private until the maintainers publish a security advisory.

The maintainers will verify the issue and contact you on how it will be handled.

## Scope

This policy covers the IAM Proxy Italia distribution in this repository, including:

- SATOSA frontends and backends shipped or configured by this project.
- SAML2, OIDC, SPID, CIE, and eIDAS flows implemented or adapted here.
- OpenID4VP presentation and OpenID4VCI issuance configuration and glue code.
- Status List publication and checks owned by this repository.
- Docker Compose files, default configuration, and published images built from this repository.

Out of scope: vulnerabilities that exist only in an upstream dependency with no exploit path through this distribution, and issues that exist only because a deployment uses weak key material, example secrets, or disabled trust checks.
A dependency CVE that affects users of this project may still be reported so the pin can be tightened.
Report a vulnerability that exists only in `pyeudiw` to [italia/eudi-wallet-it-python](https://github.com/italia/eudi-wallet-it-python/security/advisories/new).
Report a vulnerability that exists only in the wallet instance demo to that demo repository.

## Handling a report

When a report is accepted, maintainers open a draft GitHub security advisory.
Discussion and the fix stay in that draft and, when needed, in a temporary private fork.
The reporter is credited on the advisory.
GitHub may assign a CVE identifier.

When the fix is ready, maintainers publish a release and the matching container image, then publish the advisory.
The published advisory names the affected versions and the patched version.
Operators should upgrade to that patched release and image.

## Coordinated disclosure

Please wait for the published advisory before sharing details of the vulnerability.
If a vulnerability is being exploited, maintainers cooperate with the competent CSIRT under coordinated disclosure.
