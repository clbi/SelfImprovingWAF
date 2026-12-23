package appmap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	fileName    = "map.json"
	fileVersion = 1
	// unconfirmedField replaces the name of a field that few visitors have
	// sent, when an example is written to disk.
	unconfirmedField = "{unconfirmed}"
)

type file struct {
	Version  int        `json:"version"`
	Salt     []byte     `json:"salt"`
	Map      *Map       `json:"map"`
	Examples []*Example `json:"examples"`
}

func (c *core) load() error {
	if c.dir == "" {
		return nil
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	name := filepath.Join(c.dir, fileName)
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("%s is damaged: %w", name, err)
	}
	if f.Version != fileVersion {
		return fmt.Errorf("%s has version %d, but this WAF reads version %d", name, f.Version, fileVersion)
	}
	if f.Map == nil || len(f.Salt) == 0 || slices.Contains(f.Map.Endpoints, nil) || slices.Contains(f.Examples, nil) {
		return fmt.Errorf("%s is damaged: parts are missing", name)
	}
	c.salt, c.updated = f.Salt, f.Map.UpdatedAt
	maps.Copy(c.skipped, f.Map.Skipped)
	c.matcher = f.Map.Matcher()
	for _, ex := range f.Examples {
		if e := c.matcher.exact[endpointKey(ex.Method, ex.Path)]; e != nil {
			c.examples[e] = append(c.examples[e], ex)
		}
	}
	return nil
}

// save writes the map if it has changed. The file is replaced in one step, so a
// crash leaves either the old or the new one.
func (c *core) save() error {
	c.mu.Lock()
	if c.dir == "" || !c.dirty {
		c.mu.Unlock()
		return nil
	}
	data, err := json.Marshal(c.confirmed())
	c.dirty = false
	c.mu.Unlock()
	if err == nil {
		err = replaceFile(filepath.Join(c.dir, fileName), data)
	}
	if err != nil {
		c.mu.Lock()
		c.dirty = true
		c.mu.Unlock()
	}
	return err
}

func replaceFile(name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), fileName+".*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

// confirmed returns what may be written to disk. Names of addresses and fields
// come from visitors and may hold anything, so they are left out until enough
// sources have used them.
func (c *core) confirmed() file {
	f := file{Version: fileVersion, Salt: c.salt, Map: &Map{App: c.cfg.App, UpdatedAt: c.updated, Skipped: c.skipped}}
	for _, e := range c.sorted() {
		if !c.worthKeeping(e) {
			continue
		}
		cp := *e
		cp.Fields = nil
		for _, fd := range e.Fields {
			if fd.Seen.Confirmed {
				cp.Fields = append(cp.Fields, fd)
			}
		}
		cp.Behaviour.RequestTypes = confirmedOnly(e.Behaviour.RequestTypes)
		cp.Behaviour.Redirects = confirmedOnly(e.Behaviour.Redirects)
		f.Map.Endpoints = append(f.Map.Endpoints, &cp)

		for _, ex := range c.examples[e] {
			out := ex.clone()
			if out.MediaType != "" && cp.Behaviour.RequestTypes[out.MediaType] == nil {
				out.MediaType = unconfirmedField
			}
			for i := range out.Inputs {
				x := &out.Inputs[i]
				if fd := e.Field(x.Location, x.Name); fd == nil || !fd.Seen.Confirmed {
					x.Name = unconfirmedField
					if !x.Masked {
						x.mask()
					}
				}
			}
			f.Examples = append(f.Examples, &out)
		}
	}
	return f
}

func confirmedOnly(m map[string]*Evidence) map[string]*Evidence {
	out := map[string]*Evidence{}
	for k, ev := range m {
		if ev.Confirmed {
			out[k] = ev
		}
	}
	return out
}

// prune deletes what has not been seen for the retention time.
func (c *core) prune(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := now.Add(-c.cfg.Retention)
	for _, e := range c.sorted() {
		if !c.worthKeeping(e) && e.Seen.Last.Before(limit) {
			c.drop(e)
			c.dirty = true
			continue
		}
		before := len(c.examples[e])
		c.examples[e] = slices.DeleteFunc(c.examples[e], func(ex *Example) bool { return ex.Time.Before(limit) })
		c.dirty = c.dirty || len(c.examples[e]) != before
		if len(c.examples[e]) == 0 {
			delete(c.examples, e)
		}
		before = len(e.Fields)
		e.Fields = slices.DeleteFunc(e.Fields, func(f *Field) bool { return !f.Seen.Confirmed && f.Seen.Last.Before(limit) })
		c.dirty = c.dirty || len(e.Fields) != before
		for _, f := range e.Fields {
			before := len(f.Values)
			f.Values = slices.DeleteFunc(f.Values, func(v *Value) bool { return v.Seen.Last.Before(limit) })
			if len(f.Values) != before {
				f.ValuesPartial = true
				c.dirty = true
			}
		}
	}
}

func (c *core) sorted() []*Endpoint {
	return slices.SortedFunc(maps.Values(c.matcher.exact), func(a, b *Endpoint) int {
		if n := strings.Compare(a.Path, b.Path); n != 0 {
			return n
		}
		return strings.Compare(a.Method, b.Method)
	})
}

// public returns a deep copy without anything that identifies sources.
func (e *Endpoint) public() *Endpoint {
	cp := *e
	cp.Seen = e.Seen.public()
	if e.Scan != nil {
		scan := *e.Scan
		cp.Scan = &scan
	}
	b := &cp.Behaviour
	b.Statuses = maps.Clone(b.Statuses)
	b.ResponseTypes = maps.Clone(b.ResponseTypes)
	b.Credentials = maps.Clone(b.Credentials)
	b.RequestTypes = publicFacts(b.RequestTypes)
	b.Redirects = publicFacts(b.Redirects)
	b.MaxBody.Reached = nil
	cp.Fields = nil
	for _, f := range e.Fields {
		fc := *f
		fc.Seen = f.Seen.public()
		fc.Kinds = publicFacts(f.Kinds)
		fc.MaxLength.Reached, fc.Lowest.Reached, fc.Highest.Reached = nil, nil, nil
		fc.Values = nil
		for _, v := range f.Values {
			fc.Values = append(fc.Values, &Value{v.Value, v.Seen.public()})
		}
		cp.Fields = append(cp.Fields, &fc)
	}
	return &cp
}

func (ev Evidence) public() Evidence {
	ev.Hashes = nil
	return ev
}

func publicFacts[K comparable](m map[K]*Evidence) map[K]*Evidence {
	if m == nil {
		return nil
	}
	out := make(map[K]*Evidence, len(m))
	for k, ev := range m {
		p := ev.public()
		out[k] = &p
	}
	return out
}
