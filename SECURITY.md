# Security

VaultShare is a personal project, shared as is. It uses standard algorithms from the
Go standard library and HashiCorp Vault, and it is tested by its author. There has
been no independent audit, and none is planned. The code and the tests are open.

## 📣 Reporting a vulnerability

Please do not publish details in an issue. Use
[Report a vulnerability](https://github.com/yacasper/vaultshare/security/advisories/new)
instead; only the maintainer can see such a report.

## ✅ What VaultShare protects against

- Fewer Shares than the threshold reveal nothing about the key.
- The Payload without enough Shares does not reveal the secret.
- An altered Payload is detected, and nothing is released.
- An altered or foreign Share is detected and named, if the Payload is genuine.
- The program contains no code that opens network connections.

## 🚫 What it does not protect against

- **Anyone with the Payload and enough Shares.** They can recover the secret.
- **Malware or a keylogger** on the computer where the secret is typed or recovered.
- **Replacement of the Payload together with enough Shares.** Files are not signed,
  so a complete forged bundle looks genuine.
- **Old copies.** After `refresh`, the old Payload with enough old Shares still
  works. Destroy them, or change the secret if they may have been copied.
- **Loss.** If the Payload or too many Shares are lost, nobody can recover the secret.

## 📌 Known limits

- **Memory.** Keys, secrets and Shares are overwritten after use where possible.
  The Go runtime and the operating system may still keep copies, for example in swap.
- **Forced termination.** Ctrl+C, closing the terminal and a normal termination
  request remove unfinished files. A forced kill or a power failure cannot be
  handled: look for files named `.vaultshare-*.tmp` in the output folder and delete
  them. During `combine --output`, such a file can contain the secret.
- **USB drives.** FAT and exFAT do not store access permissions, so anyone who
  holds the drive can read its files.
- **Deleted files** can often be restored, especially on SSDs and USB drives.
- **Visible metadata.** The files show the creation time, the bundle ID, the number
  of Shares, the threshold and the approximate size of the secret.
- **Printed cards.** A QR code is a readable copy of a file, not encryption. Printers,
  photos and scanner apps can keep or upload copies.
- **Screen.** Terminal recording and screen sharing can capture a displayed secret.
