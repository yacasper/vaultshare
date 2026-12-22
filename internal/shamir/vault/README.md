# Vendored Shamir implementation

An unmodified copy of the `shamir` package from
[HashiCorp Vault](https://github.com/hashicorp/vault/tree/v1.21.4/shamir),
version v1.21.4, licensed under MPL-2.0 (see `LICENSE`).

It is copied because depending on the whole Vault module makes `govulncheck`
report vulnerabilities of the Vault server, which would hide relevant findings.

Do not edit these files: a test in the parent package compares their checksums
with the upstream release. Check upstream for changes before every release.
