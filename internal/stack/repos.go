package stack

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Repo is a host folder the PO connected; adimd sees it at /repos/<Name>.
type Repo struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// repoNameRe matches the names adimd's repo lookup accepts.
var repoNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidRepoName reports whether name can name a connected repo.
func ValidRepoName(name string) bool {
	return repoNameRe.MatchString(name) && !strings.Contains(name, "..")
}

// Registry is the PO's list of connected repos, in $ADIM_HOME/repos.json.
type Registry struct {
	File string
}

// List returns the connected repos, sorted by name.
func (r Registry) List() ([]Repo, error) {
	b, err := os.ReadFile(r.File)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read repos: %w", err)
	}
	var repos []Repo
	if err := json.Unmarshal(b, &repos); err != nil {
		return nil, fmt.Errorf("read repos %s: %w", r.File, err)
	}
	slices.SortFunc(repos, func(a, b Repo) int { return strings.Compare(a.Name, b.Name) })
	return repos, nil
}

// Add connects the git repo at path under name; an empty name uses the
// folder's name.
func (r Registry) Add(path, name string) (Repo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Repo{}, fmt.Errorf("repo path: %w", err)
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return Repo{}, fmt.Errorf("repo path: %w", err)
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return Repo{}, fmt.Errorf("%s is not a folder", abs)
	}
	if _, err := os.Stat(filepath.Join(abs, ".git")); err != nil {
		return Repo{}, fmt.Errorf("%s is not a git repo (no .git)", abs)
	}
	if name == "" {
		name = filepath.Base(abs)
	}
	if !ValidRepoName(name) {
		return Repo{}, fmt.Errorf("repo name %q is invalid: want letters, digits, '.', '_' and '-'; pass -name", name)
	}
	repos, err := r.List()
	if err != nil {
		return Repo{}, err
	}
	for _, x := range repos {
		if x.Name == name && x.Path != abs {
			return Repo{}, fmt.Errorf("repo %q is already %s; pass -name to pick another name", name, x.Path)
		}
		if x.Path == abs && x.Name != name {
			return Repo{}, fmt.Errorf("%s is already connected as %q", abs, x.Name)
		}
		if x == (Repo{Name: name, Path: abs}) {
			return x, nil
		}
	}
	repo := Repo{Name: name, Path: abs}
	return repo, r.save(append(repos, repo))
}

// Check reports the first connected repo whose folder is gone. `up`
// checks before it changes anything: the engine only notices a missing
// bind source after the old adimd is removed.
func Check(repos []Repo) error {
	for _, x := range repos {
		if fi, err := os.Stat(x.Path); err != nil || !fi.IsDir() {
			return fmt.Errorf("connected repo %q is no longer at %s; `adim repo remove %s`, or put it back", x.Name, x.Path, x.Name)
		}
	}
	return nil
}

// Remove disconnects the repo called name.
func (r Registry) Remove(name string) error {
	repos, err := r.List()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(repos, func(x Repo) bool { return x.Name == name })
	if i < 0 {
		return fmt.Errorf("no repo called %q", name)
	}
	return r.save(slices.Delete(repos, i, i+1))
}

func (r Registry) save(repos []Repo) error {
	slices.SortFunc(repos, func(a, b Repo) int { return strings.Compare(a.Name, b.Name) })
	b, err := json.MarshalIndent(repos, "", "  ")
	if err != nil {
		return fmt.Errorf("save repos: %w", err)
	}
	// `adim repo add` may come before `adim init`.
	if err := os.MkdirAll(filepath.Dir(r.File), 0o700); err != nil {
		return fmt.Errorf("save repos: %w", err)
	}
	tmp := r.File + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("save repos: %w", err)
	}
	if err := os.Rename(tmp, r.File); err != nil {
		return fmt.Errorf("save repos: %w", err)
	}
	return nil
}
