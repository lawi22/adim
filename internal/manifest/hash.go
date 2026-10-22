package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/lawi22/adim/internal/canonjson"
)

// Canonical returns the RFC 8785 canonical JSON form of m. Formatting,
// comments and key order in the source YAML do not affect it.
func (m *Manifest) Canonical() ([]byte, error) {
	c := *m
	c.normalize()
	b, err := canonjson.Marshal(&c)
	if err != nil {
		return nil, fmt.Errorf("canonicalize manifest: %w", err)
	}
	return b, nil
}

// Hash returns the lowercase hex SHA-256 of m's canonical form. Approvals
// reference this hash.
func (m *Manifest) Hash() (string, error) {
	b, err := m.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
