package manifest

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"go.yaml.in/yaml/v3"
)

// Catalog is a compiled PO-owned profile catalog.
type Catalog struct {
	ctx      *cue.Context
	profiles cue.Value
	src      []byte
}

// Resolved is a manifest that passed validation, together with what the
// catalog adds to it.
type Resolved struct {
	Manifest    *Manifest
	Image       string
	TestCommand []string
	Hash        string
}

// LoadCatalog compiles CUE catalog source. filename is used in errors.
func LoadCatalog(filename string, src []byte) (*Catalog, error) {
	ctx := cuecontext.New()
	v := ctx.CompileBytes(src, cue.Filename(filename))
	if err := v.Err(); err != nil {
		return nil, fmt.Errorf("load catalog %s: %w", filename, formatCUE(err, ""))
	}
	if err := v.Validate(); err != nil {
		return nil, fmt.Errorf("load catalog %s: %w", filename, formatCUE(err, ""))
	}
	profiles := v.LookupPath(cue.MakePath(cue.Str("profiles")))
	if !profiles.Exists() {
		return nil, fmt.Errorf("load catalog %s: no profiles defined", filename)
	}
	return &Catalog{ctx: ctx, profiles: profiles, src: slices.Clone(src)}, nil
}

// Source returns the catalog's CUE source, which the PM reads to staff
// within the ceiling.
func (c *Catalog) Source() []byte { return slices.Clone(c.src) }

// PMManifest generates the PM's manifest for an engagement from the pm
// profile, whose fields must all be concrete.
func (c *Catalog) PMManifest(engagement string) ([]byte, error) {
	p := c.profiles.LookupPath(cue.MakePath(cue.Str(PMRole)))
	if !p.Exists() {
		return nil, errors.New("the catalog defines no pm profile")
	}
	var f struct {
		Model       string   `json:"model"`
		Read        []string `json:"read"`
		Write       []string `json:"write"`
		Network     []string `json:"network"`
		TTLMinutes  int      `json:"ttl_minutes"`
		TokenBudget int      `json:"token_budget"`
	}
	if err := p.Decode(&f); err != nil {
		return nil, fmt.Errorf("pm profile: every field must be concrete: %w", err)
	}
	m := Manifest{
		Engagement: engagement, Worker: PMWorker, Role: PMRole, Model: f.Model,
		Read: f.Read, Write: f.Write, Network: f.Network, InputsFrom: []string{},
		TTLMinutes: f.TTLMinutes, TokenBudget: f.TokenBudget, Purpose: PMPurpose,
	}
	b, err := yaml.Marshal(&m)
	if err != nil {
		return nil, fmt.Errorf("pm manifest: %w", err)
	}
	return b, nil
}

// Roles lists the roles the catalog defines.
func (c *Catalog) Roles() []string {
	var roles []string
	it, err := c.profiles.Fields()
	if err != nil {
		return nil
	}
	for it.Next() {
		roles = append(roles, it.Selector().Unquoted())
	}
	return roles
}

// Validate unifies m's access fields with the profile named by m.Role.
// Anything outside the profile fails.
func (c *Catalog) Validate(m *Manifest) (*Resolved, error) {
	// cue.Str builds a plain field label, so a role can never select a
	// definition, a hidden field or a nested path.
	profile := c.profiles.LookupPath(cue.MakePath(cue.Str(m.Role)))
	if !profile.Exists() {
		return nil, fmt.Errorf("worker %s: unknown role %q (catalog roles: %s)",
			m.Worker, m.Role, strings.Join(c.Roles(), ", "))
	}

	// The manifest is encoded as data, never compiled as CUE source.
	access := map[string]any{
		"role":         m.Role,
		"model":        m.Model,
		"read":         m.Read,
		"write":        m.Write,
		"network":      m.Network,
		"ttl_minutes":  m.TTLMinutes,
		"token_budget": m.TokenBudget,
	}
	if len(m.InputsFrom) > 0 {
		access["inputs_from"] = m.InputsFrom
	}
	v := profile.Unify(c.ctx.Encode(access))
	if err := v.Validate(cue.Concrete(true)); err != nil {
		return nil, fmt.Errorf("worker %s: exceeds profile %q: %w", m.Worker, m.Role, formatCUE(err, "profiles."+m.Role+"."))
	}

	r := &Resolved{Manifest: m}
	if err := v.LookupPath(cue.ParsePath("image")).Decode(&r.Image); err != nil {
		return nil, fmt.Errorf("worker %s: profile %q image: %w", m.Worker, m.Role, err)
	}
	if tc := v.LookupPath(cue.ParsePath("test_command")); tc.Exists() {
		if err := tc.Decode(&r.TestCommand); err != nil {
			return nil, fmt.Errorf("worker %s: profile %q test_command: %w", m.Worker, m.Role, err)
		}
	}
	h, err := m.Hash()
	if err != nil {
		return nil, err
	}
	r.Hash = h
	return r, nil
}

// formatCUE turns CUE errors into "path: message" lines without source
// positions, which point into the catalog rather than the manifest.
// trimPrefix is removed from paths so they name manifest fields.
func formatCUE(err error, trimPrefix string) error {
	type group struct {
		disjunction bool
		conflicts   [][2]string
		lines       []string
	}
	var order []string
	groups := map[string]*group{}
	for _, e := range cueerrors.Errors(err) {
		path := strings.TrimPrefix(strings.Join(e.Path(), "."), trimPrefix)
		g, ok := groups[path]
		if !ok {
			g = &group{}
			groups[path] = g
			order = append(order, path)
		}
		format, args := e.Msg()
		switch {
		case strings.Contains(format, "empty disjunction"):
			g.disjunction = true
		case format == "conflicting values %s and %s" && len(args) == 2:
			g.conflicts = append(g.conflicts, [2]string{fmt.Sprint(args[0]), fmt.Sprint(args[1])})
			g.lines = append(g.lines, fmt.Sprintf(format, args...))
		default:
			g.lines = append(g.lines, fmt.Sprintf(format, args...))
		}
	}
	var out []string
	for _, path := range order {
		g := groups[path]
		lines := g.lines
		if msg, ok := disjunctionMessage(g.disjunction, g.conflicts); ok {
			lines = []string{msg}
		}
		for _, l := range slices.Compact(lines) {
			if path != "" {
				l = path + ": " + l
			}
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return err
	}
	return errors.New(strings.Join(out, "; "))
}

// disjunctionMessage rewrites the conflicts of a failed disjunction as
// "given is not allowed (allowed: ...)". The given value is the one that
// appears in every conflict; the others are the allowed alternatives.
func disjunctionMessage(disjunction bool, conflicts [][2]string) (string, bool) {
	if !disjunction || len(conflicts) < 2 {
		return "", false
	}
	for _, given := range conflicts[0] {
		var allowed []string
		for _, c := range conflicts {
			switch given {
			case c[0]:
				allowed = append(allowed, c[1])
			case c[1]:
				allowed = append(allowed, c[0])
			default:
				allowed = nil
			}
			if allowed == nil {
				break
			}
		}
		if len(allowed) == len(conflicts) {
			slices.Sort(allowed)
			return fmt.Sprintf("%s is not allowed (allowed: %s)", given, strings.Join(allowed, ", ")), true
		}
	}
	return "", false
}
