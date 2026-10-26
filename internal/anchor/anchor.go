// Package anchor publishes the audit log's head to a witness on another
// machine, and checks a local log against what the witness recorded.
//
// adimd signs every anchor with its own Ed25519 key; the witness accepts
// only anchors signed by that key, with a sequence number past the last
// one, and countersigns each one it stores. Rewriting the local log, even
// with every hash recomputed, then disagrees with the witness.
package anchor

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lawi22/adim/internal/canonjson"
)

// Anchor is one published audit head.
type Anchor struct {
	Seq    uint64 `json:"seq"`
	Hash   string `json:"hash"`
	TS     string `json:"ts"`
	Reason string `json:"reason"`
}

// Signed is an anchor and adimd's signature over it.
type Signed struct {
	Anchor
	BrokerSig string `json:"broker_sig"`
}

// Receipt is a stored anchor, countersigned by the witness. Index is its
// position in the witness's store, from 0.
type Receipt struct {
	Index      uint64 `json:"index"`
	Signed     Signed `json:"anchor"`
	WitnessTS  string `json:"witness_ts"`
	WitnessSig string `json:"witness_sig"`
}

// Domain separators keep a signature for one purpose from verifying as
// another.
const (
	anchorDomain  = "adim-anchor-v1\n"
	receiptDomain = "adim-receipt-v1\n"
)

// Message is the signed form of an anchor.
func Message(a Anchor) ([]byte, error) {
	b, err := canonjson.Marshal(map[string]any{
		"seq": strconv.FormatUint(a.Seq, 10), "hash": a.Hash, "ts": a.TS, "reason": a.Reason,
	})
	if err != nil {
		return nil, fmt.Errorf("anchor message: %w", err)
	}
	return append([]byte(anchorDomain), b...), nil
}

// ReceiptMessage is the signed form of a receipt.
func ReceiptMessage(r Receipt) ([]byte, error) {
	b, err := canonjson.Marshal(map[string]any{
		"index": strconv.FormatUint(r.Index, 10), "seq": strconv.FormatUint(r.Signed.Seq, 10),
		"hash": r.Signed.Hash, "ts": r.Signed.TS, "reason": r.Signed.Reason,
		"broker_sig": r.Signed.BrokerSig, "witness_ts": r.WitnessTS,
	})
	if err != nil {
		return nil, fmt.Errorf("receipt message: %w", err)
	}
	return append([]byte(receiptDomain), b...), nil
}

// Sign signs an anchor with adimd's key.
func Sign(a Anchor, key ed25519.PrivateKey) (Signed, error) {
	msg, err := Message(a)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Anchor: a, BrokerSig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))}, nil
}

// VerifyAnchor checks adimd's signature on an anchor.
func VerifyAnchor(s Signed, broker ed25519.PublicKey) error {
	msg, err := Message(s.Anchor)
	if err != nil {
		return err
	}
	if !verify(broker, msg, s.BrokerSig) {
		return fmt.Errorf("anchor seq %d: not signed by adimd's key", s.Seq)
	}
	return nil
}

// Countersign signs a receipt with the witness's key.
func Countersign(r Receipt, key ed25519.PrivateKey) (Receipt, error) {
	msg, err := ReceiptMessage(r)
	if err != nil {
		return Receipt{}, err
	}
	r.WitnessSig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
	return r, nil
}

// VerifyReceipt checks the witness's signature on a receipt and, when
// broker is set, adimd's signature on the anchor inside it.
func VerifyReceipt(r Receipt, witness, broker ed25519.PublicKey) error {
	msg, err := ReceiptMessage(r)
	if err != nil {
		return err
	}
	if !verify(witness, msg, r.WitnessSig) {
		return fmt.Errorf("receipt %d: not signed by the witness's key", r.Index)
	}
	if broker != nil {
		return VerifyAnchor(r.Signed, broker)
	}
	return nil
}

func verify(pub ed25519.PublicKey, msg []byte, sig string) bool {
	b, err := base64.StdEncoding.DecodeString(sig)
	return err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, b)
}

// Key files hold one base64 line: the 32-byte seed for a private key, the
// 32-byte public key for a public one.
const (
	privatePrefix = "adim-ed25519-private:"
	publicPrefix  = "adim-ed25519-public:"
)

// GenerateKey writes a new key pair to path (mode 0600) and path.pub.
// It refuses to replace an existing key.
func GenerateKey(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the key file.
	if err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}
	_, werr := fmt.Fprintln(f, privatePrefix+base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := errors.Join(werr, f.Close()); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(path+".pub", []byte(PublicString(pub)+"\n"), 0o644); err != nil { //nolint:gosec // G306: a public key.
		return nil, fmt.Errorf("write public key: %w", err)
	}
	return pub, nil
}

// PublicString encodes a public key as its key file holds it.
func PublicString(pub ed25519.PublicKey) string {
	return publicPrefix + base64.StdEncoding.EncodeToString(pub)
}

// LoadPrivate reads a private key file.
func LoadPrivate(path string) (ed25519.PrivateKey, error) {
	b, err := readKey(path, privatePrefix, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// LoadPublic reads a public key file.
func LoadPublic(path string) (ed25519.PublicKey, error) {
	b, err := readKey(path, publicPrefix, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(b), nil
}

// ParsePublic decodes a public key from its key file form.
func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := decodeKey(strings.TrimSpace(s), publicPrefix, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(b), nil
}

func readKey(path, prefix string, size int) ([]byte, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the key file.
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	b, err := decodeKey(strings.TrimSpace(string(raw)), prefix, size)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

func decodeKey(s, prefix string, size int) ([]byte, error) {
	enc, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return nil, fmt.Errorf("not an %s key", strings.TrimSuffix(prefix, ":"))
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("malformed %s key", strings.TrimSuffix(prefix, ":"))
	}
	return b, nil
}
