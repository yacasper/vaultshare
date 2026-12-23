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

You need one Payload and enough Shares, on USB drives or on printed cards. You can mix both.
If you do not know how many Shares are enough, start anyway: VaultShare tells you.

1. Meet at a computer that you all trust. Do not send files, texts or photos of cards by
   e-mail or chat.
2. [Install VaultShare](#-install-vaultshare), start it and press `2` (Recover Secret).
3. Give it the [drives](#-from-usb-drives) or the [cards](#-from-printed-cards).
4. Get the secret:
   - **A text** is shown after you type `yes`. Write it down, then press Enter to hide it.
   - **A file** is saved in the current folder when you press Enter. You can also type
     another name.
5. Delete everything that you copied to the computer or phone.

### 💾 From USB drives

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-recover-dark.png">
  <img src="assets/guide-recover-light.png" alt="Two holders bring their USB drives. On a trusted computer, type 2 in VaultShare and drag in one drive after the other. VaultShare gives the secret back. Then delete any copied files.">
</picture>

Drag the first drive into the window and press Enter. VaultShare finds the files on it and
asks for the next drive if it needs more Shares.

You can also drag in a single file, or a folder with the files of all holders.

### 📄 From printed cards

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-recover-cards-dark.png">
  <img src="assets/guide-recover-cards-light.png" alt="Two holders bring their printed cards. Scan the Payload code from one card and the Share code from each card. In VaultShare, type 2, paste each text and press Enter. VaultShare gives the secret back. With a phone, copy the text and never search for it.">
</picture>

First scan the **Payload** code of one card, then the **Your Share** code of each card. Paste
every text into VaultShare and press Enter.

- **With a USB QR scanner,** which types the text by itself, you do not need to paste. This is
  the safest way.
- **With a phone,** turn off the internet and **copy** the text. Do not tap *Search* or
  *Open*: that would send it to the internet. Move it to the computer by cable or AirDrop. If
  you can, use a different phone for each card.
- **If a code is damaged,** type the text that is printed next to the Share. The Payload is
  the same on every card, so take it from another one.

If a card says that the Payload is not on it, you also need the `payload.vsb` file or the card
with the Payload.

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

First choose [who can open the secret](#-hand-out-the-files). Then start VaultShare, press `1`
(Create Recovery Bundle) and answer the questions:

| Question | Answer |
|---|---|
| What to back up | A text, such as a password, or a file of up to 100 MiB, which you can drag into the window |
| Number of Shares, and how many are needed | Two of three suits most families: one Share may get lost |
| Output directory | A new folder for the files |
| A folder for every USB drive | `yes` for option 1, `no` for option 2 |
| Cards with QR codes | `yes`. Paper still works when a USB drive has failed |
| The secret, if it is a text | Type it twice. It stays hidden |

Keep the secret somewhere else too until you have recovered it once on another computer.

## 🤝 Hand out the files

### 👥 Option 1: the holders can open it without you

This is the simplest way and suits most families.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-together-dark.png">
  <img src="assets/guide-hand-out-together-light.png" alt="VaultShare prepares the folders usb-1, usb-2 and usb-3. Each holds the Payload, one Share, a card to print and README.txt, and goes to a different holder. You keep one more copy of the Payload. Any two holders can recover the secret, even without you. One holder alone cannot open anything.">
</picture>

1. Copy the content of each `usb-` folder to its own USB drive.
2. Add VaultShare for Windows and macOS to every drive, so that nobody has to look for it
   in ten years.
3. Print the `card.html` of every folder.
4. Give each drive and its card to a different person.
5. Keep `payload.vsb`, or its printed `payload-card.html`, yourself as a spare copy.

### 🏦 Option 2: the holders also need a Payload from a safe place

Choose this if the holders should not be able to act before the time comes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-hand-out-apart-dark.png">
  <img src="assets/guide-hand-out-apart-light.png" alt="Each of the three holders gets one Share. One copy of the Payload is in a bank safe deposit box, another with a notary or your will. Two holders and a Payload recover the secret. All holders without a Payload cannot recover anything.">
</picture>

1. Give each holder one Share, its printed card (`card-1.html` for `share-1.vss`), and
   VaultShare for Windows and macOS.
2. Put `payload.vsb` and its printed `payload-card.html` in **at least two** safe places. If
   every copy is lost, the Shares are useless.
3. Tell the holders where the Payload is.

### 🖨️ Printing the cards

Open a card in a browser and print it at 100% size on **your own printer**: one in a shop or
office may keep a copy. Then scan it once to see that it is readable.

A card is not locked. Whoever takes a photo of it has a copy of the Share.

Only a short secret, such as a password, fits on a card. For a file or a long text, the cards
hold just the Shares, and recovery also needs `payload.vsb`.

### ✅ In both cases

- **Delete the Shares and cards from your computer** once they are handed out.
- Make sure that the holders know each other, but **do not put a list of them on the drives
  or cards**. A finder would know where to look for the other Shares.

## 🔄 Keep the backup working

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-maintain-dark.png">
  <img src="assets/guide-maintain-light.png" alt="A year has passed: check the bundle. A Share is lost or a holder leaves on good terms: refresh the bundle. You no longer trust a holder: change the secret itself and create a new bundle. The secret has changed: create a new bundle.">
</picture>

**The yearly check** needs the Payload and enough Shares to be complete. A holder can also
check a single drive or card: VaultShare then tests that the Share belongs to the Payload.
Press `3` (Check Bundle) and give it the files or codes as for a recovery. The secret is not
shown.

**A refresh** creates a new Payload and new Shares for the same secret. It cannot switch
off the old files:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guide-refresh-dark.png">
  <img src="assets/guide-refresh-light.png" alt="After a refresh, the new Payload with two new Shares recovers the secret. The new Payload with two old Shares is refused. The old Payload with two old Shares still recovers the secret, so destroy all old files.">
</picture>

That is why you must destroy every old Payload, Share and card after a refresh. If you cannot be
sure that they are gone, or you no longer trust a holder, only changing the secret itself
helps.

## 🆘 Problems

| Message | What to do |
|---|---|
| `not enough shares` | Find another Share of the same bundle |
| `share does not match the payload` | This Share is damaged or belongs to another bundle. Try a different one. If all are refused, try another Payload |
| `authentication failed` | The Payload is damaged. Try another copy of it |
| `unsupported format` | Install a newer version of VaultShare |
| `contains no usable Payload` | The folder has no `.vsb` file, or the file is damaged. Try another drive |
| `contains different Payloads` | The folder holds files of several bundles. Drag in the right `.vsb` file first, then the folder |
| `pasted text: ...` | The text is incomplete or from the wrong code. Copy all of it, and start with the Payload |
| `file already exists` | Choose another folder or file name |

Without the Payload and enough Shares, nobody can recover the secret, not even the author
of VaultShare.
