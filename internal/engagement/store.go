package engagement

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/lawi22/adim/internal/ids"
)

// store persists engagements as JSON under dir/engagements, and the
// broker's counters in dir/broker.json. Only the broker writes here.
type store struct {
	dir string
}

type counters struct {
	NextEngagement int `json:"next_engagement"`
	NextUID        int `json:"next_uid"`
}

func (s store) engagementDir(id string) string { return filepath.Join(s.dir, "engagements", id) }

func (s store) manifestPath(id string, n int, worker string) string {
	return filepath.Join(s.engagementDir(id), proposalManifest(n, worker))
}

// proposalManifest is a proposal's manifest, relative to the engagement.
func proposalManifest(n int, worker string) string {
	return filepath.Join("proposals", strconv.Itoa(n), worker+".yaml")
}

// amendmentManifest is an amendment's manifest, relative to the engagement.
func amendmentManifest(n int) string {
	return filepath.Join("amendments", strconv.Itoa(n)+".yaml")
}

func (s store) reviewPath(id string, iteration int) string {
	return filepath.Join(s.engagementDir(id), "review", strconv.Itoa(iteration)+".json")
}

func (s store) load(id string) (*Engagement, error) {
	if !ids.ValidEngagement(id) {
		return nil, fmt.Errorf("engagement %q: %w", id, ErrNotFound)
	}
	b, err := os.ReadFile(filepath.Join(s.engagementDir(id), "engagement.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("engagement %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("load engagement %s: %w", id, err)
	}
	var e Engagement
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("load engagement %s: %w", id, err)
	}
	return &e, nil
}

func (s store) save(e *Engagement) error {
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("save engagement %s: %w", e.ID, err)
	}
	return writeAtomic(filepath.Join(s.engagementDir(e.ID), "engagement.json"), b)
}

func (s store) list() ([]*Engagement, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "engagements"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list engagements: %w", err)
	}
	var out []*Engagement
	for _, d := range entries {
		if !d.IsDir() || !ids.ValidEngagement(d.Name()) {
			continue
		}
		e, err := s.load(d.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b *Engagement) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (s store) loadCounters() (counters, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "broker.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return counters{NextEngagement: 1}, nil
	}
	if err != nil {
		return counters{}, fmt.Errorf("load counters: %w", err)
	}
	var c counters
	if err := json.Unmarshal(b, &c); err != nil {
		return counters{}, fmt.Errorf("load counters: %w", err)
	}
	return c, nil
}

func (s store) saveCounters(c counters) error {
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("save counters: %w", err)
	}
	return writeAtomic(filepath.Join(s.dir, "broker.json"), b)
}

// writeAtomic replaces path with data via a synced temporary file.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
