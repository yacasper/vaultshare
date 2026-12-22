# VaultShare

VaultShare is an offline command-line tool for backing up critical secrets, such
as a password manager's master password. It encrypts the secret and splits the
encryption key into Shares for people you trust. Recovering the secret takes the
encrypted file and a set number of Shares, for example any two of three.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.png">
  <img src="assets/how-it-works-light.png" alt="How VaultShare works. Back up: VaultShare encrypts your secret on your computer and creates a Payload, which is the encrypted secret, and three Shares of the key for different people or places. Recover: the Payload and any two Shares give the secret back. The Payload with one Share stays locked.">
</picture>

## Install

The first release is being tested. Pre-releases are on the
[releases page](https://github.com/yacasper/vaultshare/releases). To build from
source, install Go 1.27 or later and run:

```bash
go install github.com/yacasper/vaultshare/cmd/vaultshare@latest
```

The [guide](GUIDE.md) explains installation and recovery step by step, without
technical background.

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

## Security

VaultShare uses no cryptographic algorithms of its own. AES-256-GCM encryption and
SHA-384 hashing come from the Go standard library, and Shamir's Secret Sharing comes
unmodified from HashiCorp Vault. There are no accounts, network access or telemetry.

I checked the program myself: the format matches a second, separate implementation,
altered and damaged files are tested, and the binary contains no network code. The
code and the tests are open, so you can check everything yourself.

This is a personal project. I made it for my own secrets and share it for free, as
is. There has been no independent audit, and none is planned.

As with any backup, do not rely on a single copy. Keep several copies of the Payload
and run `vaultshare drill` from time to time. [SECURITY.md](SECURITY.md) lists what
VaultShare does and does not protect against.

## Development

Go 1.27 or later is required.

```bash
make build     # build bin/vaultshare
make -j check  # run tests, the linter and the vulnerability scan
```

## License

[Apache License 2.0](LICENSE). Licenses of the included components are in
[THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
