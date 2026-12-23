package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// formStore remembers where the forms on each page are sent. When a form
// changes, it is the rules of that address that need to pause, not those of
// the page. It is kept on disk, since an update can happen while the WAF is
// down.
type formStore struct {
	path string

	mu    sync.Mutex
	pages map[string]map[string]pageForms // by app and path
}

// pageForms also has the targets before the latest change, since requests to
// the old ones are affected too.
type pageForms struct {
	Now    []rules.Endpoint `json:"now,omitempty"`
	Before []rules.Endpoint `json:"before,omitempty"`
}

func openForms(dir string) (*formStore, error) {
	s := &formStore{path: filepath.Join(dir, "forms.json"), pages: map[string]map[string]pageForms{}}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.pages); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	return s, nil
}

func (s *formStore) record(f scanner.Finding) error {
	var now []rules.Endpoint
	for _, form := range f.Forms {
		target := rules.Endpoint{Method: form.Method, Path: form.Action}
		if form.Action != "" && !slices.Contains(now, target) {
			now = append(now, target)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.pages[f.App][f.Path]
	if slices.Equal(old.Now, now) {
		return nil
	}
	if s.pages[f.App] == nil {
		s.pages[f.App] = map[string]pageForms{}
	}
	s.pages[f.App][f.Path] = pageForms{Now: now, Before: old.Now}
	return s.save()
}

// targets returns where the forms on a page are and were sent.
func (s *formStore) targets(app, path string) []rules.Endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	page := s.pages[app][path]
	return slices.Concat(page.Now, page.Before)
}

func (s *formStore) save() error {
	data, err := json.Marshal(s.pages)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
