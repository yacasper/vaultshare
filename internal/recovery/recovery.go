// Package recovery creates, restores and refreshes recovery bundles. It is the
// only place where encryption keys exist, and it never hands them out.
package recovery

import (
	"errors"
	"fmt"
	"math"
	"time"
	"uuid"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/shamir"
)

var (
	// ErrNotEnoughShares means that fewer distinct Shares than the threshold
	// were supplied.
	ErrNotEnoughShares = shamir.ErrNotEnoughParts
	// ErrReconstruction means that matching Shares did not produce a key.
	ErrReconstruction = errors.New("cannot reconstruct the key")
	// ErrGenerationLimit means that a bundle cannot be refreshed any more.
	ErrGenerationLimit = errors.New("the bundle has reached the last possible generation")
)

// Bundle is a complete set of a Payload and all of its Shares.
type Bundle struct {
	Payload bundle.Payload
	Shares  []bundle.Share
}

// Wipe overwrites the Share data in memory.
func (b *Bundle) Wipe() {
	for _, share := range b.Shares {
		crypto.Wipe(share.Data)
	}
}

// NamedShare is a Share with a name for error messages, usually its path.
type NamedShare struct {
	Name string
	bundle.Share
}

// WipeShares overwrites the data of loaded Shares in memory.
func WipeShares(shares []NamedShare) {
	for _, share := range shares {
		crypto.Wipe(share.Data)
	}
}

// Secret is a recovered secret. Call Wipe when it is no longer needed.
type Secret struct {
	Kind  bundle.Kind
	Data  []byte
	frame []byte // The memory behind Data.
}

// Wipe overwrites the secret in memory.
func (s *Secret) Wipe() { crypto.Wipe(s.frame) }

// Create encrypts a secret under a new key and splits the key into the given
// number of Shares.
func Create(kind bundle.Kind, secret []byte, shares, threshold uint8, now time.Time) (*Bundle, error) {
	return build(kind, secret, bundle.Meta{
		BundleID:    uuid.NewV4(),
		Generation:  1,
		CreatedAt:   now.UTC().Truncate(time.Second),
		TotalShares: shares,
		Threshold:   threshold,
	})
}

// build is the only function that encrypts. Each call uses its own key, so a
// key can never encrypt two Payloads.
func build(kind bundle.Kind, secret []byte, meta bundle.Meta) (*Bundle, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	frame, err := bundle.EncodeFrame(kind, secret)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(frame)
	key := crypto.NewKey()
	defer crypto.Wipe(key)

	parts, err := shamir.Split(key, meta.TotalShares, meta.Threshold)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Payload: bundle.Payload{Meta: meta}}
	for i, part := range parts {
		share := bundle.Share{Meta: meta, Index: uint8(i + 1), Data: part}
		b.Shares = append(b.Shares, share)
		b.Payload.ShareDigests = append(b.Payload.ShareDigests, share.Digest())
	}
	b.Payload.Nonce, b.Payload.Ciphertext, err = crypto.Seal(key, frame, b.Payload.AAD())
	if err != nil {
		return nil, err
	}
	return b, nil
}

// CheckResult describes Shares that match a Payload.
type CheckResult struct {
	Distinct   []NamedShare
	Duplicates []string // Names of repeated Shares, which do not count.
}

// Check compares every Share with the Payload. A single Share that does not
// match is an error, which names it. Check does not require the threshold.
//
// The Payload is not authenticated yet, so an error identifies a bad Share only
// if the Payload itself is genuine.
func Check(payload bundle.Payload, shares []NamedShare) (CheckResult, error) {
	var result CheckResult
	seen := map[uint8]bool{}
	for _, share := range shares {
		if err := payload.CheckShare(share.Share); err != nil {
			return CheckResult{}, fmt.Errorf("%s: %w", share.Name, err)
		}
		// Shares with equal indexes are identical, as both match one digest.
		if seen[share.Index] {
			result.Duplicates = append(result.Duplicates, share.Name)
			continue
		}
		seen[share.Index] = true
		result.Distinct = append(result.Distinct, share)
	}
	return result, nil
}

// Restore recovers the secret. It returns nothing unless every Share matches
// and the Payload is authentic.
func Restore(payload bundle.Payload, shares []NamedShare) (*Secret, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	checked, err := Check(payload, shares)
	if err != nil {
		return nil, err
	}
	key, err := reconstruct(payload, checked.Distinct)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(key)
	return open(payload, key)
}

func reconstruct(payload bundle.Payload, shares []NamedShare) ([]byte, error) {
	parts := make([][]byte, len(shares))
	for i, share := range shares {
		parts[i] = share.Data
	}
	key, err := shamir.Combine(parts, payload.Threshold)
	if err != nil && !errors.Is(err, ErrNotEnoughShares) {
		err = fmt.Errorf("%w: %w", ErrReconstruction, err)
	}
	return key, err
}

func open(payload bundle.Payload, key []byte) (*Secret, error) {
	frame, err := crypto.Open(key, payload.Nonce, payload.Ciphertext, payload.AAD())
	if err != nil {
		return nil, err
	}
	kind, data, err := bundle.DecodeFrame(frame)
	if err != nil {
		crypto.Wipe(frame)
		return nil, err
	}
	return &Secret{Kind: kind, Data: data, frame: frame}, nil
}

// Refresh creates the next generation of a bundle with a new key, Payload and
// Shares. The old Payload with enough old Shares still recovers the secret.
func Refresh(payload bundle.Payload, old []NamedShare, shares, threshold uint8, now time.Time) (*Bundle, error) {
	if payload.Generation == math.MaxUint32 {
		return nil, ErrGenerationLimit
	}
	secret, err := Restore(payload, old)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe()
	return build(secret.Kind, secret.Data, bundle.Meta{
		BundleID:    payload.BundleID,
		Generation:  payload.Generation + 1,
		CreatedAt:   now.UTC().Truncate(time.Second),
		TotalShares: shares,
		Threshold:   threshold,
	})
}
