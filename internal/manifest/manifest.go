// Package manifest parses worker manifests, validates them against the
// PO-owned profile catalog, hashes them and renders their blast radius.
package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/lawi22/adim/internal/ids"
)

// MaxSize is the largest manifest file Parse accepts.
const MaxSize = 64 << 10

// MaxPurposeLen is the longest purpose, in runes, Parse accepts.
const MaxPurposeLen = 500

// Mount names a manifest may use. Which ones a role may read or write is
// decided by the catalog.
const (
	MountBaseline  = "baseline"
	MountWorkspace = "workspace"
	MountInputs    = "inputs"
	// MountSandboxes is every sandbox of the engagement, read-only; only
	// the PM profile allows it.
	MountSandboxes = "sandboxes"
)

// PMRole and PMWorker name the engagement's PM. Proposals cannot use
// either for a worker.
const (
	PMRole   = "pm"
	PMWorker = "pm"
)

// PMPurpose is the purpose of every PM manifest.
const PMPurpose = "Plan, staff and review this engagement for the PO; never write work product"

var knownMounts = []string{MountBaseline, MountInputs, MountSandboxes, MountWorkspace}

// Manifest is the access spec for one worker, written by the PM and
// approved by the PO.
type Manifest struct {
	Engagement  string   `yaml:"engagement" json:"engagement"`
	Worker      string   `yaml:"worker" json:"worker"`
	Role        string   `yaml:"role" json:"role"`
	Model       string   `yaml:"model" json:"model"`
	Read        []string `yaml:"read" json:"read"`
	Write       []string `yaml:"write" json:"write"`
	Network     []string `yaml:"network" json:"network"`
	InputsFrom  []string `yaml:"inputs_from" json:"inputs_from"`
	TTLMinutes  int      `yaml:"ttl_minutes" json:"ttl_minutes"`
	TokenBudget int      `yaml:"token_budget" json:"token_budget"`
	Purpose     string   `yaml:"purpose" json:"purpose"`
}

// Parse strictly decodes one YAML manifest and checks its syntax.
// Unknown fields, duplicate keys and multiple documents are rejected.
// Parse does not check the catalog ceiling; see Catalog.Validate.
func Parse(data []byte) (*Manifest, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("manifest is %d bytes, limit is %d", len(data), MaxSize)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("manifest is empty")
		}
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return nil, fmt.Errorf("parse manifest: %s", strings.Join(te.Errors, "; "))
		}
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("manifest must contain exactly one YAML document")
	}
	m.normalize()
	if err := m.check(); err != nil {
		return nil, err
	}
	return &m, nil
}

// normalize makes absent lists empty, so that an omitted list and an
// empty one parse, hash and validate the same way.
func (m *Manifest) normalize() {
	for _, l := range []*[]string{&m.Read, &m.Write, &m.Network, &m.InputsFrom} {
		if *l == nil {
			*l = []string{}
		}
	}
}

func (m *Manifest) check() error {
	if err := m.checkText(); err != nil {
		return err
	}
	for _, f := range []struct {
		name, value string
		valid       func(string) bool
		want        string
	}{
		{"engagement", m.Engagement, ids.ValidEngagement, ids.EngagementSyntax},
		{"worker", m.Worker, ids.ValidWorker, ids.NameSyntax},
		{"role", m.Role, ids.ValidRole, ids.NameSyntax},
	} {
		if f.value == "" {
			return fmt.Errorf("missing required field %q", f.name)
		}
		if !f.valid(f.value) {
			return fmt.Errorf("%s %q is invalid: want %s", f.name, f.value, f.want)
		}
	}
	if m.Model == "" {
		return errors.New(`missing required field "model"`)
	}
	if m.Purpose == "" {
		return errors.New(`missing required field "purpose"`)
	}
	if n := len([]rune(m.Purpose)); n > MaxPurposeLen {
		return fmt.Errorf("purpose is %d characters, limit is %d", n, MaxPurposeLen)
	}
	if len(m.Network) == 0 {
		return errors.New(`missing required field "network"`)
	}
	for _, l := range []struct {
		name  string
		items []string
	}{{"read", m.Read}, {"write", m.Write}} {
		for _, mount := range l.items {
			if !slices.Contains(knownMounts, mount) {
				return fmt.Errorf("%s: unknown mount %q (mounts are %q, %q, %q and %q, never host paths)",
					l.name, mount, MountBaseline, MountInputs, MountSandboxes, MountWorkspace)
			}
		}
	}
	for _, l := range []struct {
		name  string
		items []string
	}{{"read", m.Read}, {"write", m.Write}, {"network", m.Network}, {"inputs_from", m.InputsFrom}} {
		if d, ok := firstDuplicate(l.items); ok {
			return fmt.Errorf("%s: %q is listed more than once", l.name, d)
		}
	}
	for _, w := range m.InputsFrom {
		if !ids.ValidWorker(w) {
			return fmt.Errorf("inputs_from: %q is not a valid worker name", w)
		}
		if w == m.Worker {
			return fmt.Errorf("inputs_from: worker %q cannot take inputs from itself", w)
		}
	}
	readsInputs := slices.Contains(m.Read, MountInputs)
	switch {
	case readsInputs && len(m.InputsFrom) == 0:
		return errors.New(`read includes "inputs" but inputs_from names no worker`)
	case !readsInputs && len(m.InputsFrom) > 0:
		return errors.New(`inputs_from is set but read does not include "inputs"`)
	}
	return nil
}

// checkText rejects control and format characters (such as terminal
// escapes and bidi overrides) in every string, so nothing in a manifest
// can disguise how it renders to the PO.
func (m *Manifest) checkText() error {
	fields := []struct {
		name  string
		value string
	}{
		{"engagement", m.Engagement}, {"worker", m.Worker}, {"role", m.Role},
		{"model", m.Model}, {"purpose", m.Purpose},
	}
	for _, l := range []struct {
		name  string
		items []string
	}{{"read", m.Read}, {"write", m.Write}, {"network", m.Network}, {"inputs_from", m.InputsFrom}} {
		for _, s := range l.items {
			fields = append(fields, struct{ name, value string }{l.name, s})
		}
	}
	for _, f := range fields {
		for _, r := range f.value {
			if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
				return fmt.Errorf("%s contains control or format character %U; manifests must be plain single-line text", f.name, r)
			}
		}
	}
	return nil
}

func firstDuplicate(items []string) (string, bool) {
	seen := make(map[string]bool, len(items))
	for _, s := range items {
		if seen[s] {
			return s, true
		}
		seen[s] = true
	}
	return "", false
}
