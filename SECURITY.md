# Security Policy

waypost processes files that may be written by another machine or agent. Treat inbox content, filenames, headers, state and verdict files as untrusted input. See [the detailed threat model](docs/SECURITY.md).

## Reporting a vulnerability

Please do not publish exploit details, real inbox messages, local paths, device identifiers or credentials in a public issue or pull request.

If GitHub private vulnerability reporting is enabled for this repository, use it. If it is unavailable, open a minimal issue asking the maintainer to arrange a private contact channel; do not include the vulnerability details until a private channel is established.

There is no guaranteed response time. Please include a minimal reproduction with synthetic data once a private channel is available.

## Scope and limitations

The project is designed primarily for a two-machine deployment. The synchronized inbox is a trust boundary; this project does not protect a host whose local administrator is malicious, and its Ed25519 helper is not a substitute for enforced sender authentication. Review [the security model](docs/SECURITY.md) before deployment.
