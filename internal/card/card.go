// Package card makes pages with QR codes that can be printed and kept on paper.
package card

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"strings"

	"rsc.io/qr"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
)

// maxText is the largest number of bytes that a QR code can hold.
const maxText = 2953

// ErrTooLarge means that a Payload does not fit into a QR code.
var ErrTooLarge = errors.New("the payload is too large for a QR code")

// Holder returns a page for one Share. The Payload is included if it is given
// and fits; otherwise the page says that the file is needed too.
func Holder(payload *bundle.Payload, share bundle.Share) ([]byte, error) {
	text, err := compact(share.Encode())
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(text)
	// This may be the only copy of the Share, so it gets more redundancy.
	code, err := draw(text, qr.Q)
	if err != nil {
		return nil, err
	}
	p := page{meta: share.Meta, title: fmt.Sprintf("Share %d of %d", share.Index, share.TotalShares)}
	p.block("share", "Your Share", code,
		"<p>One part of the key. It is different on every card.</p>"+
			"<p><b>Keep it secret.</b> A photo of this code is a copy of your Share.</p>"+
			"<p>If the code cannot be scanned, type this text without line breaks:</p><code>"+html.EscapeString(string(text))+"</code>")

	var encrypted string
	err = ErrTooLarge
	if payload != nil {
		encrypted, err = drawPayload(*payload)
	}
	switch {
	case errors.Is(err, ErrTooLarge):
		p.block("payload", "The Payload is not on this card", "",
			"<p>The Payload is the encrypted secret, a file named <b>payload.vsb</b>. You need one copy of it"+
				" together with the Shares. It is on a USB drive, on a card of its own, or in another safe place.</p>"+
				p.steps("Give VaultShare the Payload: drag in the file, or scan its card"))
	case err != nil:
		return nil, err
	default:
		p.block("payload", "Payload", encrypted,
			"<p>The encrypted secret. It is the same on every card.</p>"+p.steps("Scan the <b>Payload</b> code of one card"))
	}
	return p.bytes(), nil
}

// Payload returns a page with the Payload alone, or ErrTooLarge.
func Payload(payload bundle.Payload) ([]byte, error) {
	code, err := drawPayload(payload)
	if err != nil {
		return nil, err
	}
	p := page{meta: payload.Meta, title: "Payload"}
	p.block("payload", "Payload", code,
		"<p>The encrypted secret. This card does not reveal it, but without a Payload the Shares are useless.</p>"+
			p.steps("Scan the <b>Payload</b> code on this card"))
	return p.bytes(), nil
}

func drawPayload(payload bundle.Payload) (string, error) {
	if len(payload.Ciphertext) > maxText {
		return "", ErrTooLarge // Do not encode a large file first.
	}
	text, err := compact(payload.Encode())
	if err != nil {
		return "", err
	}
	if len(text) > maxText {
		return "", ErrTooLarge
	}
	// There are several copies, so easy scanning matters more than redundancy.
	return draw(text, qr.L)
}

// compact puts a file on a single line, so that its text can be pasted. This is
// still a valid file.
func compact(data []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(data)
	var line bytes.Buffer
	line.Grow(len(data))
	err = json.Compact(&line, data)
	return line.Bytes(), err
}

// draw returns the code as an SVG image with one unit for each module.
func draw(text []byte, level qr.Level) (string, error) {
	code, err := qr.Encode(string(text), level)
	if err != nil {
		return "", err
	}
	const border = 4 // Scanners need this much white space.
	var b strings.Builder
	size := code.Size + 2*border
	fmt.Fprintf(&b, `<svg viewBox="0 0 %d %d" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%dv%dH0z"/><path d="`, size, size, size, size)
	for y := range code.Size {
		for x := 0; x < code.Size; x++ {
			start := x
			for code.Black(x, y) {
				x++
			}
			if x > start {
				fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+border, y+border, x-start, x-start)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

type page struct {
	meta  bundle.Meta
	title string
	body  strings.Builder
}

func (p *page) block(class, title, code, text string) {
	if code != "" {
		code = `<div class="code">` + code + `</div>`
	}
	fmt.Fprintf(&p.body, `<section class="%s">%s<div><h2>%s</h2>%s</div></section>`+"\n", class, code, title, text)
}

func (p *page) steps(payload string) string {
	need := fmt.Sprintf("any %d of the %d Shares", p.meta.Threshold, p.meta.TotalShares)
	if p.meta.Threshold == p.meta.TotalShares {
		need = fmt.Sprintf("all %d Shares", p.meta.TotalShares)
	}
	return `<h3>To recover the secret</h3><ol>` +
		`<li>You need the Payload and ` + need + `. Meet at a computer that you all trust.</li>` +
		`<li>Start VaultShare and choose <b>Recover Secret</b>. Download it from github.com/yacasper/vaultshare</li>` +
		`<li>` + payload + `, paste the text into VaultShare and press Enter.</li>` +
		`<li>Do the same with the <b>Your Share</b> code of each card.</li></ol>` +
		`<h3>Scan safely</h3><p>Best: a USB scanner, which types the text itself. With a phone: turn on airplane mode,` +
		` copy the text, never search for it or open it, and move it to the computer by cable.` +
		` Do not scan all cards with one phone.</p>`
}

// All values on the page come from this program and are escaped or numeric. The
// policy makes sure that a browser loads nothing from the network.
func (p *page) bytes() []byte {
	return fmt.Appendf(nil, `<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>VaultShare card: %s</title>
<style>
@page { margin: 12mm }
* { box-sizing: border-box; margin: 0 }
body { width: 184mm; margin: 0 auto; font: 9.5pt/1.35 -apple-system, "Segoe UI", Roboto, Arial, sans-serif; color: #111; background: #fff }
header { display: flex; justify-content: space-between; align-items: baseline }
h1 { font-size: 17pt } h2 { font-size: 13pt } h3 { font-size: 10pt; margin-top: 3mm }
.meta { margin: 1mm 0 4mm; color: #444 }
section { display: flex; gap: 5mm; padding: 3mm; margin-bottom: 4mm; border: 0.7mm solid; border-radius: 3mm; break-inside: avoid }
section > div:last-child { flex: 1; min-width: 0 }
.share { border-color: #1a7f37 } .share h2 { color: #1a7f37 }
.payload { border-color: #0969da } .payload h2 { color: #0969da }
.share .code { width: 56mm } .payload .code { width: 118mm }
.code { flex: none } svg { display: block; width: 100%% }
p { margin-top: 1.5mm } ol { margin-top: 1.5mm; padding-left: 5mm } li { margin-bottom: 1mm }
code { display: block; margin-top: 1mm; font: 7.5pt/1.3 Menlo, Consolas, monospace; overflow-wrap: anywhere }
.screen { padding: 3mm; margin: 4mm 0; background: #fff8c5; border-radius: 2mm }
@media print { .screen { display: none } }
</style>
<div class="screen"><b>Print this page at 100%% size, in black and white or in color.</b> Use your own printer, not one in
a shop or office: it may keep a copy. Then scan the printed codes once to check them.</div>
<header><h1>VaultShare recovery card</h1><h1>%s</h1></header>
<p class="meta">Bundle %s &middot; generation %d &middot; %s &middot; %d of %d Shares needed</p>
%s<p>Keep this card dry, flat and away from light. It is not encrypted: whoever collects the Payload and enough Shares has the secret.</p>
</html>
`, p.title, p.title, p.meta.BundleID, p.meta.Generation, p.meta.CreatedAt.UTC().Format("2006-01-02"),
		p.meta.Threshold, p.meta.TotalShares, p.body.String())
}
