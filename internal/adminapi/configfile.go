package adminapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var (
	errConfigChanged  = errors.New("configuration has changed")
	errConfigReadOnly = errors.New("configuration file cannot be replaced")
	errReload         = errors.New("reload failed")
)

type invalidConfigError struct{ err error }

func (e *invalidConfigError) Error() string { return e.err.Error() }

// ConfigFile reads and replaces the WAF's configuration file. Use one
// ConfigFile for as long as the WAF runs, and make every reload go through it.
type ConfigFile struct {
	Path string
	// Validate checks a complete configuration without changing anything. Its
	// error is shown to the client. It must reject secrets that are written
	// directly in the configuration, since GET /v1/config returns the file.
	Validate func(content []byte) error
	// Apply switches the running WAF to the configuration without downtime. If
	// it fails, the WAF must still run with the previous one. It is called
	// during PUT /v1/config, so it must not wait for admin requests to finish.
	Apply func(ctx context.Context, content []byte) error

	mu sync.Mutex
}

// Reload applies the file as it is on disk, for example on SIGHUP.
func (c *ConfigFile) Reload(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	content, _, err := c.read()
	if err != nil {
		return err
	}
	if err := c.Validate(content); err != nil {
		return fmt.Errorf("%s: %w", c.Path, err)
	}
	return c.Apply(ctx, content)
}

func etagOf(content []byte) string {
	sum := sha256.Sum256(content)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func (c *ConfigFile) read() (content []byte, etag string, err error) {
	content, err = os.ReadFile(c.Path)
	if err != nil {
		return nil, "", err
	}
	return content, etagOf(content), nil
}

// replace validates, writes and applies, in that order. If any step fails, the
// file and the running configuration are what they were before.
func (c *ConfigFile) replace(ctx context.Context, etag string, content []byte) (newETag string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	old, current, err := c.read()
	if err != nil {
		return "", err
	}
	if etag != current {
		return "", errConfigChanged
	}
	if err := c.Validate(content); err != nil {
		return "", &invalidConfigError{err}
	}
	if err := writeAtomic(c.Path, content); err != nil {
		return "", err
	}
	if err := c.Apply(ctx, content); err != nil {
		err = fmt.Errorf("%w: %w", errReload, err)
		if restoreErr := writeAtomic(c.Path, old); restoreErr != nil {
			err = fmt.Errorf("%w; the file could not be restored: %w", err, restoreErr)
		}
		return "", err
	}
	return etagOf(content), nil
}

// writeAtomic replaces an existing file so that a reader, or a restart after a
// crash, sees either the old or the new content.
func writeAtomic(path string, content []byte) (err error) {
	defer func() {
		// EBUSY is what a single file mounted into a container gives.
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EBUSY) {
			err = fmt.Errorf("%w: %w", errConfigReadOnly, err)
		}
	}()
	// Replace what a symlink points to, not the link.
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	// A rename would succeed on a write-protected file, so check first.
	if info.Mode().Perm()&0o200 == 0 {
		return errConfigReadOnly
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	defer tmp.Close()
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The new content is in place. Syncing the directory only makes the rename
	// survive a power cut, and not every file system supports it.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
