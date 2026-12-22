# VaultShare

VaultShare is an offline command-line tool for backing up critical secrets, such
as a password manager's master password. It encrypts the secret and splits the
encryption key into Shares for people you trust. Recovering the secret takes the
encrypted file and a set number of Shares, for example any two of three.

> **Under development.** VaultShare cannot protect secrets yet, and it has not
> been independently reviewed. Do not use it for real data.

## Design

- AES-256-GCM encryption with a random key for every bundle.
- Shamir's Secret Sharing for the key.
- No accounts, network access or telemetry.
- A single binary for macOS, Linux and Windows.

## Development

Go 1.27 or later is required.

```bash
make build     # build bin/vaultshare
make -j check  # run tests, the linter and the vulnerability scan
```

## License

[Apache License 2.0](LICENSE)
