package scanner

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Snapshot is what the scanner remembers about an application, to be able to
// tell what has changed. It holds paths and hashes, but no content.
type Snapshot struct {
	ScannedAt time.Time       `json:"scanned_at"`
	Pages     map[string]Page `json:"pages"`
}

// Page is a remembered address.
type Page struct {
	Kind  Kind            `json:"kind"`
	Parts map[Part]string `json:"parts"`
	// Volatile parts differ on every visit and are not compared.
	Volatile []Part `json:"volatile,omitempty"`
}

// Store keeps snapshots between restarts, so that an update made while the WAF
// was down is noticed too.
type Store interface {
	// Load returns nil without an error if there is no snapshot for app.
	Load(app string) (*Snapshot, error)
	Save(app string, s *Snapshot) error
}

// FileStore is a Store with one JSON file per application.
type FileStore struct{ Dir string }

func (f FileStore) file(app string) string {
	// The prefix keeps an app named ".." inside the directory.
	return filepath.Join(f.Dir, "scan-"+url.PathEscape(app)+".json")
}

func (f FileStore) Load(app string) (*Snapshot, error) {
	b, err := os.ReadFile(f.file(app))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (f FileStore) Save(app string, s *Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.Dir, ".scan-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.file(app))
}
