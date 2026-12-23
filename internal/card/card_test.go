package card

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"rsc.io/qr"
	"rsc.io/qr/coding"

	"github.com/yacasper/vaultshare/internal/bundle"
)

func sample(shares uint8, ciphertext int) (bundle.Payload, bundle.Share) {
	meta := bundle.Meta{
		BundleID: uuid.NewV4(), Generation: 1, CreatedAt: time.Unix(1_800_000_000, 0).UTC(),
		TotalShares: shares, Threshold: 2,
	}
	share := bundle.Share{Meta: meta, Index: 2, Data: bytes.Repeat([]byte{0xA5}, 33)}
	payload := bundle.Payload{Meta: meta, Nonce: make([]byte, 12), Ciphertext: bytes.Repeat([]byte{0x5A, 3, 200}, ciphertext)[:ciphertext]}
	for range shares {
		payload.ShareDigests = append(payload.ShareDigests, share.Digest())
	}
	return payload, share
}

var (
	codes  = regexp.MustCompile(`<svg viewBox="0 0 (\d+) \d+"[^>]*><path fill="#fff"[^>]*/><path d="([^"]*)"/></svg>`)
	stroke = regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)
)

// read draws the codes of a page and reads them with an independent decoder.
func read(t *testing.T, page string) []string {
	t.Helper()
	var texts []string
	for _, code := range codes.FindAllStringSubmatch(page, -1) {
		const scale = 4
		var size int
		if _, err := fmt.Sscan(code[1], &size); err != nil {
			t.Fatal(err)
		}
		img := image.NewGray(image.Rect(0, 0, size*scale, size*scale))
		for i := range img.Pix {
			img.Pix[i] = 0xFF
		}
		if rest := stroke.ReplaceAllString(code[2], ""); rest != "" {
			t.Fatalf("unexpected path data %.40q", rest)
		}
		for _, m := range stroke.FindAllString(code[2], -1) {
			var x, y, width, back int
			if _, err := fmt.Sscanf(m, "M%d %dh%dv1h-%dz", &x, &y, &width, &back); err != nil || back != width {
				t.Fatalf("%q: %v", m, err)
			}
			for dx := range width * scale {
				for dy := range scale {
					img.SetGray(x*scale+dx, y*scale+dy, color.Gray{})
				}
			}
		}
		bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
		if err != nil {
			t.Fatal(err)
		}
		result, err := qrcode.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, result.GetText())
	}
	return texts
}

func TestCardsHoldTheFiles(t *testing.T) {
	t.Parallel()
	for _, shares := range []uint8{2, 3, 10, 15} {
		payload, share := sample(shares, 1040) // The size for a password.
		page, err := Holder(&payload, share)
		if err != nil {
			t.Fatal(err)
		}
		texts := read(t, string(page))
		if len(texts) != 2 {
			t.Fatalf("%d codes", len(texts))
		}
		if got, err := bundle.ParseShare([]byte(texts[0])); err != nil || !reflect.DeepEqual(got, share) {
			t.Errorf("share = %+v, %v", got, err)
		}
		if got, err := bundle.ParsePayload([]byte(texts[1])); err != nil || !reflect.DeepEqual(got, payload) {
			t.Errorf("payload = %+v, %v", got, err)
		}
		if strings.Contains(texts[0]+texts[1], "\n") {
			t.Error("text with line breaks cannot be pasted")
		}
		alone, err := Payload(payload)
		if err != nil {
			t.Fatal(err)
		}
		if got := read(t, string(alone)); len(got) != 1 || got[0] != texts[1] {
			t.Errorf("payload card holds %d codes", len(got))
		}
		if strings.Contains(string(alone), "share_data") {
			t.Error("the payload card holds a Share")
		}
	}
}

func TestCardWithoutPayload(t *testing.T) {
	t.Parallel()
	large, share := sample(3, 1<<20)
	if _, err := Payload(large); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v", err)
	}
	many, _ := sample(255, 1040)
	if _, err := Payload(many); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v", err)
	}
	for _, payload := range []*bundle.Payload{nil, &large} {
		page, err := Holder(payload, share)
		if err != nil {
			t.Fatal(err)
		}
		if len(read(t, string(page))) != 1 || !bytes.Contains(page, []byte("not on this card")) {
			t.Error("the page does not say that the Payload is missing")
		}
	}
}

func TestCardLoadsNothing(t *testing.T) {
	t.Parallel()
	payload, share := sample(2, 1040)
	page, err := Holder(&payload, share)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"<script", "http:", "https:", "src=", "href=", "url(", "@import", "%!"} {
		if bytes.Contains(page, []byte(banned)) {
			t.Errorf("the page contains %q", banned)
		}
	}
	for _, want := range []string{"default-src 'none'", "Share 2 of 2", "all 2 Shares", payload.BundleID.String()} {
		if !bytes.Contains(page, []byte(want)) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

// Every size of QR code, filled completely.
func TestAllCodeSizes(t *testing.T) {
	t.Parallel()
	text := bytes.Repeat([]byte(`{"aZ09-_:,`), maxText/10+1)
	for _, level := range []qr.Level{qr.L, qr.Q} {
		for v := coding.Version(1); v <= coding.MaxVersion; v++ {
			t.Run(fmt.Sprintf("%d-%d", level, v), func(t *testing.T) {
				t.Parallel()
				n := v.DataBytes(coding.Level(level)) - 2 // Mode, length and end mark.
				if v >= 10 {
					n-- // The length takes one more byte.
				}
				image, err := draw(text[:n], level)
				if err != nil {
					t.Fatal(err)
				}
				if size := fmt.Sprintf(`viewBox="0 0 %d `, 17+4*int(v)+8); !strings.Contains(image, size) {
					t.Errorf("level %d, version %d: not filled completely", level, v)
				}
				if got := read(t, image); len(got) != 1 || got[0] != string(text[:n]) {
					t.Errorf("level %d, version %d: wrong text", level, v)
				}
			})
		}
	}
	if _, err := draw(text[:maxText+1], qr.L); err == nil {
		t.Error("accepted too much text")
	}
}
