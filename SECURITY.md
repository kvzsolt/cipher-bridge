# Reporting a security issue

Use [GitHub private vulnerability reporting](https://github.com/kvzsolt/cipher-bridge/security/advisories/new).
Include the affected release or commit, platform, engine version, impact and the smallest synthetic
example that demonstrates the problem. Keep sensitive details out of public issues and pull requests.

The maintainer triages reports against the latest release and the development branch.
If a bug affects a separate dependency or engine, coordinate with its own security team as well.

## Lab boundaries

Use a dedicated workspace, a trusted Suricata installation and a configuration you control.
Run as an unprivileged user. An engine configuration can enable additional outputs or change
input handling. Keep those settings isolated and retain only the evidence you need.

Use synthetic fixtures. Keep customer traffic, request bodies, credentials, process arguments,
TLS material and raw engine logs out of shared build output and reports. A passing control pair
validates one marker rule under the selected configuration. It offers no assurance about production
attack coverage.
