# VaultShare Guide

This guide needs no technical background.

- [Recover a secret](#recover-a-secret): start here if someone left you files.
- [Install VaultShare](#install-vaultshare)
- [Back up a secret](#back-up-a-secret)
- [Keep the backup working](#keep-the-backup-working)
- [Problems](#problems)

## The idea

VaultShare locks a secret, such as a password, in an encrypted file. It then splits
the key to that file into several parts:

- The **Payload** (`payload.vsb`) is the encrypted secret. There is one.
- The **Shares** (`share-1.vss`, `share-2.vss`, ...) are the parts of the key. Each
  goes to a different person or place.

To get the secret back, you need the Payload and enough Shares, for example any two
of three. One Share alone is useless, so no single person can read the secret.

## Recover a secret

You need:

- the Payload, a file that ends in `.vsb`;
- enough Shares, files that end in `.vss`. If you do not know how many are needed,
  VaultShare tells you once you give it the Payload.

Use a computer that you trust. Everything works without the internet.

1. Copy the Payload and the Shares to one folder.
2. [Install VaultShare](#install-vaultshare) and start it.
3. Type `2` (Recover Secret) and press Enter.
4. Drag the Payload file into the window and press Enter.
5. Do the same with each Share.
6. A text secret is shown after you type `yes`. Write it down, then press Enter to
   hide it. If the secret is a file, type a name to save it under.
7. Delete the copies you made in step 1.

## Install VaultShare

### macOS and Linux with Homebrew

From version 0.1.0 on:

```bash
brew install yacasper/tap/vaultshare
```

Then type `vaultshare` in the terminal.

### Windows

1. Open the [releases page](https://github.com/yacasper/vaultshare/releases) and
   download the file that ends in `windows_amd64.exe`. For a computer with an ARM
   processor, take `windows_arm64.exe`.
2. Double-click it. Windows may say that it protected your PC, because the file has
   no paid signature. Click **More info**, then **Run anyway**.

### Without Homebrew

Download the archive for your system from the
[releases page](https://github.com/yacasper/vaultshare/releases) and unpack it.
`darwin` means macOS. macOS may block a program that was downloaded with a browser;
Homebrew avoids this.

### Check the download

This optional step proves that the file was built by GitHub from the published code.
It needs the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify <file> --repo yacasper/vaultshare
```

## Back up a secret

1. Start VaultShare, type `1` (Create Recovery Bundle) and press Enter.
2. Choose how many Shares to create, and how many are needed for recovery. Two of
   three suits most families. Make sure that you can lose one Share.
3. Choose a folder for the files.
4. Type the secret twice. It is not displayed while you type.
5. Give every Share to a different person, or keep it in a different place.
6. Store the Payload apart from the Shares, and **make several copies of it**. A lost
   Share can be replaced by another one, but without the Payload no number of Shares
   helps.
7. Delete the Shares from your computer.

Also store these things next to the Payload:

- a copy of VaultShare for your system, so that nobody has to look for it in ten years;
- a printed copy of this guide;
- a note that says who holds the Shares.

At first, keep the secret somewhere else too, until you have recovered it once on
another computer.

## Keep the backup working

**Practice once a year.** Choose `4` (Practice Recovery). It checks that the files
work without showing the secret.

**If a Share is lost** or somebody should no longer have one, choose `6` (Refresh
Bundle). It creates a new Payload and new Shares. Hand them out, then destroy the old
Payload and all old Shares, because together they still work.

**If the secret changes,** create a new bundle and destroy the old one.

**If strangers may have both the Payload and enough Shares,** change the secret itself.

## Problems

| Message | What to do |
|---|---|
| `not enough shares` | Find another Share of the same bundle |
| `share does not match the payload` | This Share is damaged or belongs to another bundle. Try a different one |
| `authentication failed` | The Payload is damaged. Try another copy of it |
| `unsupported format` | Install a newer version of VaultShare |
| `exists` or `file already exists` | Choose another folder or file name |

Nobody can recover the secret without the Payload and enough Shares, not even the
author of VaultShare.
