# VaultShare

VaultShare is an offline command-line tool for backing up critical secrets, such
as a password manager's master password. It encrypts the secret and splits the
encryption key into Shares for people you trust. Recovering the secret takes the
encrypted file and a set number of Shares, for example any two of three.

> **Under development.** The commands work, but there is no release yet and the
> design has not been independently reviewed. Do not rely on it for real secrets.

## Usage

Run `vaultshare` without arguments to open a menu, or use the commands directly:

```bash
vaultshare split      # encrypt a secret and create the Shares
vaultshare combine    # recover the secret
vaultshare drill      # practice recovery without revealing the secret
vaultshare verify     # check files, also in scripts
vaultshare inspect    # show the metadata of a file
vaultshare refresh    # replace a bundle, for example after removing a person
vaultshare generate   # create a random secret
```

`vaultshare <command> --help` explains every option, and `vaultshare --help` lists
the exit codes.

Store the Payload and the Shares separately. Anyone who has the Payload and enough
Shares can recover the secret. If too few Shares remain, nobody can.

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
