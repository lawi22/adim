package anchor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k", "anchor_ed25519")
	pub, err := GenerateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateKey(path); err == nil {
		t.Error("GenerateKey replaced an existing key")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %v", fi.Mode().Perm())
	}
	priv, err := LoadPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := LoadPublic(path + ".pub")
	if err != nil || !pub2.Equal(pub) || !pub.Equal(priv.Public()) {
		t.Fatalf("key round trip: %v", err)
	}
	if _, err := LoadPublic(path); err == nil {
		t.Error("a private key loaded as a public one")
	}
	if _, err := ParsePublic("adim-ed25519-public:AAAA"); err == nil {
		t.Error("a short public key parsed")
	}
}

func TestSignatures(t *testing.T) {
	dir := t.TempDir()
	bpub, _ := GenerateKey(filepath.Join(dir, "broker"))
	bkey, _ := LoadPrivate(filepath.Join(dir, "broker"))
	wpub, _ := GenerateKey(filepath.Join(dir, "witness"))
	wkey, _ := LoadPrivate(filepath.Join(dir, "witness"))
	s, err := Sign(Anchor{Seq: 7, Hash: "ab", TS: "t", Reason: "r"}, bkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAnchor(s, bpub); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Signed){
		"seq":    func(s *Signed) { s.Seq = 8 },
		"hash":   func(s *Signed) { s.Hash = "ac" },
		"reason": func(s *Signed) { s.Reason = "x" },
		"sig":    func(s *Signed) { s.BrokerSig = "!" },
	} {
		cp := s
		edit(&cp)
		if VerifyAnchor(cp, bpub) == nil {
			t.Errorf("anchor with a changed %s verified", name)
		}
	}
	if VerifyAnchor(s, wpub) == nil {
		t.Error("anchor verified with the wrong key")
	}
	r, err := Countersign(Receipt{Index: 0, Signed: s, WitnessTS: "w"}, wkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(r, wpub, bpub); err != nil {
		t.Fatal(err)
	}
	// A broker signature never passes as a witness signature: the
	// messages differ by domain.
	r2 := r
	r2.WitnessSig = s.BrokerSig
	if err := VerifyReceipt(r2, bpub, bpub); err == nil || !strings.Contains(err.Error(), "witness") {
		t.Errorf("a broker signature passed as a receipt: %v", err)
	}
}
