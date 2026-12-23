# VaultShare

**Back up your most important secret by splitting it among people you trust.**

If you lose your master password, or something happens to you, who can open your password
manager? Giving the password to one person is risky, and so is keeping it only in your
head. VaultShare encrypts the secret and splits the key into parts, called Shares. Any two
of three people, for example, can recover the secret together, but nobody can do it alone.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.png">
  <img src="assets/how-it-works-light.png" alt="How VaultShare works. Back up: VaultShare encrypts your secret on your computer and creates a Payload, which is the encrypted secret, and three Shares of the key for different people or places. Recover: the Payload and any two Shares give the secret back. The Payload with one Share stays locked.">
</picture>

- **For passwords and files** of up to 100 MiB: a master password, recovery codes, keys or
  a password database.
- **Offline.** No account, no server, no network code.
- **On USB drives and on paper.** Every holder can also get a printed card with QR codes.
- **For everyone.** A menu asks simple questions, and every holder gets a short guide.
- **Free and open source,** for macOS, Windows and Linux.

## 📦 Install

**macOS and Linux,** with [Homebrew](https://brew.sh):

```bash
brew install yacasper/tap/vaultshare
```

Then type `vaultshare` in the terminal to start it.

**Windows:** download the file that ends in `windows_amd64.exe` from the
[latest release](https://github.com/yacasper/vaultshare/releases/latest) and double-click
it. If Windows says that it protected your PC, click **More info**, then **Run anyway**:
the file has no paid signature.

<details>
<summary>Other ways to install, and how to check a download</summary>

- **Without Homebrew:** download the archive for your system from the
  [latest release](https://github.com/yacasper/vaultshare/releases/latest). On a Mac, follow
  [these steps](GUIDE.md#-on-a-mac-without-homebrew).
- **ARM processor:** take a file with `arm64` in its name. This includes Macs with an Apple
  chip.
- **With Go 1.27 or later:**
  `go install github.com/yacasper/vaultshare/cmd/vaultshare@latest`
- **Check a download:** `gh attestation verify <file> --repo yacasper/vaultshare` proves
  that GitHub built the file from this code. It needs the
  [GitHub CLI](https://cli.github.com).

</details>

### Update

**macOS and Linux:**

```bash
brew update && brew upgrade yacasper/tap/vaultshare
```

**Windows:** download the new `.exe` from the
[latest release](https://github.com/yacasper/vaultshare/releases/latest) and delete the old
one.

To see your version, look below the menu or run `vaultshare version`. Your backups
stay as they are: a new version opens the files of older releases.

## 🚀 Usage

Start VaultShare and press the number of what you want to do:

```text
  1. Create Recovery Bundle      encrypt a secret and split the key
  2. Recover Secret              open a bundle with enough Shares
  3. Check Bundle                test your files without showing the secret
  4. Refresh Bundle              replace all Shares, for example if one is lost
  5. Inspect File                show what a file is
  6. Generate Random Secret      create a strong password
  7. Exit
```

A backup is called a bundle, and the people who keep its Shares are the holders. VaultShare
prepares a folder for the USB drive of every holder, and a copy for you:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-files-dark.png">
  <img src="assets/guide-files-light.png" alt="What VaultShare creates. The folders usb-1, usb-2 and usb-3 are for the three holders. Each has payload.vsb, the encrypted secret; its own Share, such as share-1.vss; card.html with QR codes to print; and README.txt with instructions. You keep payload.vsb and payload-card.html as your own copy.">
</picture>

Print the **cards** in case a drive fails: a password can be recovered from paper alone.

**To recover the secret,** drag the drives into the window one after another, or scan the
cards and paste the text.

**The [guide](GUIDE.md) explains every step with pictures.** It needs no technical background,
so you can also give it to the holders.

### Commands

Every menu item is also a command:

| Command | What it does |
|---|---|
| `vaultshare split` | Encrypt a secret and create the Shares. `--usb` prepares the folders, `--cards` adds the cards |
| `vaultshare combine` | Recover the secret. `--folder` finds the files in a folder |
| `vaultshare verify` | Check files without showing the secret |
| `vaultshare drill` | Practice a recovery step by step, without showing the secret |
| `vaultshare refresh` | Replace the Payload and all Shares |
| `vaultshare inspect` | Show the metadata of a file |
| `vaultshare generate` | Create a random secret |

`vaultshare <command> --help` explains the options, also for scripts. `vaultshare --help`
lists the exit codes.

## 🔒 Security

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/security-dark.png">
  <img src="assets/security-light.png" alt="How VaultShare protects a secret. A random 256-bit key, used once, encrypts the secret with AES-256-GCM. The result is the Payload, which also holds a SHA-384 fingerprint of every Share. Shamir's Secret Sharing splits the key into Shares. There are 2 to the power of 256 possible keys and no password to guess, too few Shares reveal nothing, changes are detected, and nothing leaves your computer.">
</picture>

- **Standard algorithms.** AES-256-GCM and SHA-384 come from the Go standard library.
  Shamir's Secret Sharing is an unmodified copy from HashiCorp Vault. None of them is my
  own.
- **Ready for quantum computers, as far as is known.** VaultShare does not use RSA or
  elliptic curves, which a large quantum computer could break. No practical quantum attack
  on AES-256 is known.
- **Tested.** The file format matches a second, separate implementation, and the tests
  cover altered and damaged files. The code and the tests are open, so you can check
  everything yourself.

**Know the limits:**

- Whoever has the Payload and enough Shares has the secret.
- If every copy of the Payload or too many Shares are lost, nobody can recover it. Keep
  several copies of the Payload and check your files once a year.
- Malware on your computer can read a secret while you type or recover it.

[SECURITY.md](SECURITY.md) has the full list and explains how to report a vulnerability.

This is a personal project. I made it for my own secrets and share it for free, as is. I
checked it myself; there has been no independent audit, and none is planned.

More about me and my projects: [alexbuilder.com](https://alexbuilder.com).

## 🔧 Development

You need Go 1.27 or later.

```bash
make build     # build bin/vaultshare
make -j check  # run the tests, the linter and the vulnerability scan
```

## 📄 License

[Apache License 2.0](LICENSE). The licenses of the included components are in
[THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
