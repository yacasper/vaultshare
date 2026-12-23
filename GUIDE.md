# VaultShare Guide

This guide needs no technical background.

- [Recover a secret](#recover-a-secret): start here if someone left you files.
- [Install VaultShare](#install-vaultshare)
- [Back up a secret](#back-up-a-secret)
- [Hand out the files](#hand-out-the-files)
- [Keep the backup working](#keep-the-backup-working)
- [Problems](#problems)

## The idea

VaultShare locks a secret, such as a password, in an encrypted file. It then splits
the key to that file into several parts:

- The **Payload** (`payload.vsb`) is the encrypted secret. There is one.
- The **Shares** (`share-1.vss`, `share-2.vss`, ...) are the parts of the key. Each
  goes to a different person or place.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.png">
  <img src="assets/how-it-works-light.png" alt="Back up: VaultShare turns your secret into a Payload and three Shares. Recover: the Payload and any two Shares give the secret back. The Payload with one Share stays locked.">
</picture>

To get the secret back, you need the Payload and enough Shares, for example any two
of three. One Share alone is useless, so no single person can read the secret.

## Recover a secret

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-recover-dark.png">
  <img src="assets/guide-recover-light.png" alt="Two holders bring their USB drives. Copy the files to one folder on a trusted computer, type 2 in VaultShare, and drag in one Payload and each Share. VaultShare gives the secret back. Then delete the copied files.">
</picture>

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
   hide it. If the secret is a file, press Enter to save it in the current folder
   under its original name, or type another name.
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
2. Choose what to back up: text, such as a password, or a file of up to 100 MiB. You
   can drag the file into the window, or type its path and complete it with the Tab
   key. Its name is stored too, in encrypted form.
3. Choose how many Shares to create, and how many are needed for recovery. Two of
   three suits most families. Make sure that you can lose one Share.
4. Choose a folder for the files.
5. If the secret is text, type it twice. It is not displayed while you type.
6. [Hand out the files](#hand-out-the-files), then delete the Shares from your
   computer.

At first, keep the secret somewhere else too, until you have recovered it once on
another computer.

## Hand out the files

Never keep the Payload together with enough Shares to open it. The Payload with fewer
Shares than needed does not reveal the secret.

There are two good ways to store the Payload.

### Option 1: every holder gets a copy of the Payload

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-together-dark.png">
  <img src="assets/guide-hand-out-together-light.png" alt="VaultShare prepares the folders usb-1, usb-2 and usb-3. Each holds the Payload, one Share and README.txt, and goes to a different holder. You keep one more copy of the Payload. Any two holders can recover the secret, even without you. One holder alone cannot open anything.">
</picture>

This is the simplest way and suits most families. VaultShare prepares it for you: answer
`yes` when it asks about folders for USB drives. It creates `usb-1`, `usb-2` and so on,
one for each holder, with:

- `payload.vsb`, the same for everyone;
- one Share, different for everyone;
- `README.txt`, a short guide to recovery.

Copy the content of each folder to its own USB drive, and add VaultShare for Windows and
macOS, so that nobody has to look for it in ten years. A printed copy of this guide is
useful too. Then delete the folders from your computer.

Make sure that the holders know each other. **Do not put a list of the holders on the
drives:** whoever finds one would know where to look for the others.

Keep the `payload.vsb` outside of these folders yourself.

When the secret is needed, enough holders meet and already have everything. The
drawback: they can also do this without you.

### Option 2: the Payload is kept separately

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-apart-dark.png">
  <img src="assets/guide-hand-out-apart-light.png" alt="Each of the three holders gets one Share. One copy of the Payload is in a bank safe deposit box, another with a notary or your will. Two holders and a Payload recover the secret. All holders without a Payload cannot recover anything.">
</picture>

Answer `no` to the question about USB drives, and give the holders only their Shares, the
program and this guide. Put the Payload where they can get it only when the time comes,
for example in a bank safe deposit box, with a notary or with your will. Tell them where
it is.

Keep **at least two copies in different places**. A lost Share can be replaced by
another one, but without the Payload no number of Shares helps.

### When the holders meet

Meet at a computer that you all trust and follow
[Recover a secret](#recover-a-secret). Do not send the Shares through one chat or
mailbox: whoever gets into it could collect them all.

## Keep the backup working

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-maintain-dark.png">
  <img src="assets/guide-maintain-light.png" alt="A year has passed: check the bundle. A Share is lost or a holder leaves on good terms: refresh the bundle. You no longer trust a holder: change the secret itself and create a new bundle. The secret has changed: create a new bundle.">
</picture>

**Check the files once a year.** Choose `3` (Check Bundle) and give it the Payload and
enough Shares. It tests that they recover the secret, without showing it.

**If a Share is lost** or a holder is replaced on good terms, choose `4` (Refresh
Bundle). It creates a new Payload and new Shares. Hand them out, then destroy all
copies of the old Payload and all old Shares, because together they still work. If you
cannot be sure that all of them are gone, change the secret itself.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-refresh-dark.png">
  <img src="assets/guide-refresh-light.png" alt="After a refresh, the new Payload with two new Shares recovers the secret. The new Payload with two old Shares is refused. The old Payload with two old Shares still recovers the secret, so destroy all old files.">
</picture>

**If you no longer trust a holder,** change the secret itself and create a new bundle. A
refresh does not take away access: with the old Payload and enough old Shares, that
person can still recover the secret.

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
