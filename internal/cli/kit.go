package cli

import (
	"fmt"
	"strings"
)

const releasesURL = "https://github.com/yacasper/vaultshare/releases"

// holderNote is saved next to the files of every holder. It must make sense to
// somebody who has never heard of VaultShare. It names no other holders,
// because a finder would then know where to look.
func holderNote(shares, threshold uint8, card bool) []byte {
	need := fmt.Sprintf("any %d of the %d drives", threshold, shares)
	if shares == threshold {
		need = fmt.Sprintf("all %d drives", shares)
	}
	page := ""
	if card {
		page = "  card.html      a page to print, in case this drive fails\n"
	}
	text := fmt.Sprintf(`VAULTSHARE RECOVERY DRIVE

This drive holds one part of a secret backup. Keep it in a safe place.
On its own it does not reveal the secret.

  payload.vsb    the encrypted secret, the same on every drive
  share-*.vss    your part of the key, different on every drive
%s
TO RECOVER THE SECRET

You need %s.

  1. Meet the other holders at a computer that you all trust.
     Do not send these files by e-mail or chat.
  2. Start VaultShare. If it is not on this drive, download it from
     %s
  3. Choose "Recover Secret".
  4. Drag this drive, or the folder with its files, into the window and
     press Enter. Then do the same with each of the other drives.
  5. If you copied files to the computer, delete them when you are done.

ONCE A YEAR

Check that this drive still works: start VaultShare, choose "Check Bundle"
and drag this drive into the window. If it asks for more Shares, press Enter.
This does not reveal the secret.

Full guide: https://github.com/yacasper/vaultshare/blob/main/GUIDE.md
`, page, need, releasesURL)
	return []byte(strings.ReplaceAll(text, "\n", "\r\n")) // Old versions of Notepad need this.
}
