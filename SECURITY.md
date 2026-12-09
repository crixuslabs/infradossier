# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Please do not open a public issue.

You will get an acknowledgement within three working days and a first assessment
within ten. We agree a disclosure date with you. By default the advisory is
published together with the fixed release, and no later than 90 days after your
report. Reporters are credited unless they ask not to be.

## Scope

In scope:

- the `infradossier` package and command
- release distributions and their attestations

Out of scope:

- the findings infradossier reports about your own infrastructure
- wrong or missing findings, which are ordinary bugs: open an issue

## Supported versions

Security fixes go into the latest release only.

## Verifying a release

Every release on PyPI is published from this repository's release workflow through PyPI trusted publishing, and the distributions carry a signed build provenance attestation:

```sh
gh attestation verify infradossier-0.1.0-py3-none-any.whl --repo crixuslabs/infradossier
```
