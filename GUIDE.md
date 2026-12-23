# VaultShare Guide

This guide needs no technical background. **Did someone leave you files?** Go straight to
[Recover a secret](#-recover-a-secret).

- 💡 [How it works](#-how-it-works)
- 🔓 [Recover a secret](#-recover-a-secret)
- 📦 [Install VaultShare](#-install-vaultshare)
- 🔐 [Back up a secret](#-back-up-a-secret)
- 🤝 [Hand out the files](#-hand-out-the-files)
- 🔄 [Keep the backup working](#-keep-the-backup-working)
- 🆘 [Problems](#-problems)

## 💡 How it works

VaultShare locks your secret, such as a password, in an encrypted file and splits the key
to that file into parts.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.png">
  <img src="assets/how-it-works-light.png" alt="Back up: VaultShare turns your secret into a Payload and three Shares. Recover: the Payload and any two Shares give the secret back. The Payload with one Share stays locked.">
</picture>

| Word | Meaning |
|---|---|
| **Payload** | The encrypted secret: `payload.vsb`. All copies of it are the same |
| **Share** | One part of the key: `share-1.vss`, `share-2.vss` and so on. Each is different |
| **Holder** | A person who keeps a Share for you |
| **Bundle** | The Payload and all Shares that belong to it |

One rule follows from this: **whoever has the Payload and enough Shares has the secret.**
With fewer Shares, nobody can open it.

## 🔓 Recover a secret

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-recover-dark.png">
  <img src="assets/guide-recover-light.png" alt="Two holders bring their USB drives. On a trusted computer, type 2 in VaultShare and drag in each drive, or one folder with all files. VaultShare finds the files and gives the secret back. Then delete any copied files.">
</picture>

You need one Payload and enough Shares. If you do not know how many are enough, start
anyway: VaultShare tells you after you give it the Payload.

1. Meet at a computer that you all trust. Do not send the files by e-mail or chat, where
   someone could collect them.
2. [Install VaultShare](#-install-vaultshare) and start it.
3. Press `2` (Recover Secret).
4. Drag the first USB drive into the window and press Enter. VaultShare finds the files on
   it and asks for the next drive if it needs more Shares.
5. Get the secret:
   - **A text** is shown after you type `yes`. Write it down, then press Enter to hide it.
   - **A file** is saved in the current folder under its original name when you press
     Enter. You can also type another name.
6. If you copied any files to the computer, delete them.

Instead of a drive, you can drag in a single file or a folder with all files. VaultShare
looks in the folder and in the folders directly inside it, but no deeper.

### 🖨️ Recover from printed cards

If a drive no longer works, use the QR codes on the card. Choose Recover Secret as above, then
scan the **Payload** code of one card, paste its text into VaultShare and press Enter. Do the
same with the **Your Share** code of each card. You can mix cards and drives.

- **With a USB QR scanner:** it types the text into VaultShare by itself. This is the safest way.
- **With a phone:** turn on airplane mode, scan the code and **copy** the text. Never tap
  *Search* or *Open*: that sends the text to the internet. Move the text to the computer by
  cable, then delete it from the phone. Do not scan all cards with the same phone.
- **Without a scanner:** the text of the Share is printed next to its code, so you can type it.

If the card says that the Payload is not on it, you also need the file `payload.vsb` or the
card with the Payload.

## 📦 Install VaultShare

VaultShare works without the internet. You need a connection only to download it.

**Windows.** Download the file that ends in `windows_amd64.exe` from the
[releases page](https://github.com/yacasper/vaultshare/releases) and double-click it. If
Windows says that it protected your PC, click **More info**, then **Run anyway**: the file
has no paid signature.

**macOS and Linux.** Install it with [Homebrew](https://brew.sh), then type
`vaultshare` in the terminal:

```bash
brew install yacasper/tap/vaultshare
```

<details>
<summary>Other ways to install, and how to check a download</summary>

- **Windows on an ARM processor:** take the file that ends in `windows_arm64.exe`.
- **Without Homebrew:** download the archive for your system from the releases page and
  unpack it. For a Mac with an Apple chip, take `macos_arm64`; for an Intel Mac,
  `macos_amd64`. macOS may block a program downloaded with a browser.
- **Check a download:** this command of the [GitHub CLI](https://cli.github.com) proves
  that GitHub built the file from the published code:

  ```bash
  gh attestation verify <file> --repo yacasper/vaultshare
  ```

</details>

## 🔐 Back up a secret

Start VaultShare, press `1` (Create Recovery Bundle) and answer the questions:

| Question | Answer |
|---|---|
| What to back up | A text, such as a password, or a file of up to 100 MiB. Drag the file into the window, or type its path with the help of the Tab key |
| Number of Shares, and how many are needed | Two of three suits most families: one Share may get lost |
| Output directory | A new folder for the files |
| Folders for USB drives | `yes` for option 1 below, `no` for option 2 |
| Cards with QR codes | `yes` to get pages that you can print, see [below](#%EF%B8%8F-print-the-cards) |
| The secret, if it is a text | Type it twice. It stays hidden |

Then [hand out the files](#-hand-out-the-files). Keep the secret somewhere else too until
you have recovered it once on another computer.

## 🤝 Hand out the files

Decide who should be able to open the secret without you.

### 👥 Option 1: the holders can open it without you

This is the simplest way and suits most families.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-together-dark.png">
  <img src="assets/guide-hand-out-together-light.png" alt="VaultShare prepares the folders usb-1, usb-2 and usb-3. Each holds the Payload, one Share and README.txt, and goes to a different holder. You keep one more copy of the Payload. Any two holders can recover the secret, even without you. One holder alone cannot open anything.">
</picture>

1. Copy the content of each `usb-` folder to its own USB drive.
2. Add VaultShare for Windows and macOS to every drive, so that nobody has to look for it
   in ten years.
3. Give each drive to a different person.
4. Keep the `payload.vsb` that lies next to the folders yourself, as a spare copy.

### 🏦 Option 2: the holders also need a Payload from a safe place

Choose this if the holders should not be able to act before the time comes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-apart-dark.png">
  <img src="assets/guide-hand-out-apart-light.png" alt="Each of the three holders gets one Share. One copy of the Payload is in a bank safe deposit box, another with a notary or your will. Two holders and a Payload recover the secret. All holders without a Payload cannot recover anything.">
</picture>

1. Give each holder one Share, together with VaultShare for Windows and macOS.
2. Put the Payload in **at least two** safe places. If every copy is lost, the Shares are
   useless.
3. Tell the holders where the Payload is.

### 🖨️ Print the cards

A USB drive may fail within a few years, while paper lasts for decades. If you chose cards,
open them in a browser and print them at 100% size, one page each:

| Card | For |
|---|---|
| `card.html` in every `usb-` folder | The holder of this drive. It has the Share and the Payload |
| `card-1.html`, `card-2.html` and so on | The holders in option 2. They have only the Share |
| `payload-card.html` | You, or the place where the Payload is kept |

- **Treat a card like the Share itself.** Whoever photographs it has a copy.
- **Use your own printer.** Printers in shops and offices may keep a copy.
- **Scan every printed card once** to see that it is readable, and check it with Check Bundle.
- The Payload fits on a card only if the secret is short, such as a password. Otherwise the
  card says that `payload.vsb` is needed too.

### ✅ In both cases

- **Delete the Shares and their cards from your computer** once they are handed out.
- Make sure that the holders know each other, but **do not put a list of them on the
  drives**. A finder would know where to look for the other Shares.

## 🔄 Keep the backup working

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-maintain-dark.png">
  <img src="assets/guide-maintain-light.png" alt="A year has passed: check the bundle. A Share is lost or a holder leaves on good terms: refresh the bundle. You no longer trust a holder: change the secret itself and create a new bundle. The secret has changed: create a new bundle.">
</picture>

**The yearly check** needs the Payload and enough Shares to be complete. A holder can also
check a single drive: VaultShare then tests that the Share belongs to the Payload.

**A refresh** creates a new Payload and new Shares for the same secret. It cannot switch
off the old files:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-refresh-dark.png">
  <img src="assets/guide-refresh-light.png" alt="After a refresh, the new Payload with two new Shares recovers the secret. The new Payload with two old Shares is refused. The old Payload with two old Shares still recovers the secret, so destroy all old files.">
</picture>

That is why you must destroy every old Payload and Share after a refresh. If you cannot be
sure that they are gone, or you no longer trust a holder, only changing the secret itself
helps.

## 🆘 Problems

| Message | What to do |
|---|---|
| `not enough shares` | Find another Share of the same bundle |
| `share does not match the payload` | This Share is damaged or belongs to another bundle. Try a different one. If all are refused, try another Payload |
| `authentication failed` | The Payload is damaged. Try another copy of it |
| `unsupported format` | Install a newer version of VaultShare |
| `contains no usable Payload` | The folder has no `.vsb` file, or it is damaged. Choose another folder or drive |
| `contains different Payloads` | The folder holds files of several bundles. Drag in the right `.vsb` file first, then the folder |
| `file already exists` | Choose another folder or file name |

Without the Payload and enough Shares, nobody can recover the secret, not even the author
of VaultShare.
