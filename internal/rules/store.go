package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Store holds the rules of every app and saves them to disk. It is safe for
// concurrent use.
type Store struct {
	dir string
	now func() time.Time

	// sets is read on every request and replaced as a whole.
	sets atomic.Pointer[map[string]*ruleSet]

	mu        sync.Mutex // guards the fields below
	rules     map[string]*entry
	notes     []Notification
	lastSaved []byte
}

// entry is a rule with its live counters. Entries are never changed once they
// are in the store; tx.put replaces them.
type entry struct {
	Rule
	blocked *atomic.Int64
	trial   *counter // adds to Rule.Trial
	change  *counter // adds to Rule.Pending.Trial
}

// snapshot is the rule including what was counted since it was stored.
func (e *entry) snapshot() Rule {
	r := e.Rule
	r.Blocked += e.blocked.Load()
	r.Trial = e.trial.addTo(r.Trial)
	if r.Pending != nil {
		p := *r.Pending
		p.Trial = e.change.addTo(p.Trial)
		r.Pending = &p
	}
	return r
}

// counter counts the live part of a Trial.
type counter struct {
	requests, hits, undetermined atomic.Int64
	lastHit, lastUndetermined    atomic.Int64 // Unix nanoseconds

	mu      sync.Mutex
	against []objection // the latest from each source, newest first
}

type objection struct {
	source netip.Prefix
	at     time.Time
}

func (c *counter) count(v Verdict, now time.Time, client netip.Addr) {
	if v == Violates || v == Undetermined {
		source := network(client)
		c.mu.Lock()
		c.against = slices.DeleteFunc(c.against, func(o objection) bool { return o.source == source })
		c.against = slices.Insert(c.against, 0, objection{source, now})
		c.against = c.against[:min(len(c.against), maxObjectors)]
		c.mu.Unlock()
	}
	switch v {
	case Violates:
		c.hits.Add(1)
		c.lastHit.Store(now.UnixNano())
	case Undetermined:
		c.undetermined.Add(1)
		c.lastUndetermined.Store(now.UnixNano())
	}
	c.requests.Add(1)
}

// network is what counts as one independent source, as in the map.
func network(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := addr.BitLen()
	if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
		bits = 24
		if addr.Is6() {
			bits = 48
		}
	}
	p, _ := addr.Prefix(bits) // an address that is not known gives no prefix
	return p
}

func (c *counter) addTo(t *Trial) *Trial {
	if t == nil || c == nil {
		return t
	}
	sum := *t
	sum.Requests += c.requests.Load()
	sum.Hits += c.hits.Load()
	sum.Undetermined += c.undetermined.Load()
	if n := c.lastHit.Load(); n != 0 {
		sum.LastHit = time.Unix(0, n).UTC()
	}
	if n := c.lastUndetermined.Load(); n != 0 {
		sum.LastUndetermined = time.Unix(0, n).UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.against) > 0 {
		sum.Against = slices.Clone(t.Against)
		for _, o := range c.against {
			sum.Against = append(sum.Against, o.at)
		}
		slices.SortFunc(sum.Against, func(a, b time.Time) int { return b.Compare(a) })
		sum.Against = sum.Against[:min(len(sum.Against), maxObjectors)]
	}
	return &sum
}

// OpenStore reads the rules saved in dir, which is created if needed. Only one
// store may use a directory at a time.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	saved, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{
		dir: dir, now: func() time.Time { return time.Now().UTC() },
		rules: make(map[string]*entry), notes: saved.Notifications,
	}
	for _, r := range saved.Rules {
		e := &entry{Rule: r, blocked: new(atomic.Int64)}
		if r.Trial != nil {
			e.trial = new(counter)
		}
		if r.Pending != nil {
			e.change = new(counter)
		}
		s.rules[r.ID] = e
	}
	s.publish()
	return s, nil
}

// tx is a set of changes that take effect together, once they are saved.
type tx struct {
	now   time.Time
	rules map[string]*entry
	notes []Notification
}

// get gives a copy of an entry that can be changed and put back.
func (t *tx) get(app, id string) (*entry, error) {
	e := t.rules[id]
	if e == nil || e.App != app {
		return nil, ErrNotFound
	}
	c := *e
	return &c, nil
}

func (t *tx) put(e *entry) { t.rules[e.ID] = e }

func (t *tx) notify(n Notification) {
	t.notes = append(t.notes, n)
	if len(t.notes) > maxNotifications {
		t.notes = slices.Clone(t.notes[len(t.notes)-maxNotifications:])
	}
}

// update runs fn, saves the outcome and then puts it into force. If anything
// fails, nothing has changed. Otherwise changed is called for each new or changed
// rule, where old is nil for a new one.
func (s *Store) update(fn func(*tx) error, changed func(old, new *entry)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := &tx{now: s.now(), rules: maps.Clone(s.rules), notes: slices.Clone(s.notes)}
	if err := fn(t); err != nil {
		return err
	}

	state := savedState{Version: stateVersion, Rules: make([]Rule, 0, len(t.rules)), Notifications: t.notes}
	for _, e := range t.rules {
		state.Rules = append(state.Rules, e.snapshot())
	}
	sortRules(state.Rules)
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("rules: save state: %w", err)
	}
	if !bytes.Equal(data, s.lastSaved) {
		if err := saveState(s.dir, data); err != nil {
			return fmt.Errorf("rules: save state: %w", err)
		}
		s.lastSaved = data
	}
	before := s.rules
	s.rules, s.notes = t.rules, t.notes
	s.publish()
	for id, e := range t.rules {
		if old := before[id]; old != e {
			changed(old, e)
		}
	}
	return nil
}

func (s *Store) publish() {
	sets := make(map[string]*ruleSet)
	for _, e := range s.rules {
		if sets[e.App] == nil {
			sets[e.App] = &ruleSet{}
		}
		sets[e.App].add(e)
	}
	s.sets.Store(&sets)
}

func (s *Store) list(app string) []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Rule
	for _, e := range s.rules {
		if e.App == app {
			out = append(out, e.snapshot())
		}
	}
	sortRules(out)
	return out
}

func sortRules(rules []Rule) {
	slices.SortFunc(rules, func(a, b Rule) int {
		if c := strings.Compare(a.App, b.App); c != 0 {
			return c
		}
		if c := strings.Compare(a.Endpoint.Path, b.Endpoint.Path); c != 0 {
			return c
		}
		if c := strings.Compare(a.Endpoint.Method, b.Endpoint.Method); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

const (
	stateFile    = "rules.json"
	stateVersion = 1
)

type savedState struct {
	Version       int            `json:"version"`
	Rules         []Rule         `json:"rules"`
	Notifications []Notification `json:"notifications"`
}

// loadState reads the saved state. A missing file means a first start. A file
// that cannot be understood is an error, since starting without rules would
// silently remove protection.
func loadState(dir string) (savedState, error) {
	path := filepath.Join(dir, stateFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return savedState{Version: stateVersion}, nil
	}
	if err != nil {
		return savedState{}, fmt.Errorf("rules: read state: %w", err)
	}
	var s savedState
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&s); err != nil {
		return savedState{}, fmt.Errorf("rules: %s is corrupt: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return savedState{}, fmt.Errorf("rules: %s is corrupt: data after the end", path)
	}
	if err := s.validate(); err != nil {
		return savedState{}, fmt.Errorf("rules: %s is corrupt: %w", path, err)
	}
	return s, nil
}

func (s savedState) validate() error {
	if s.Version != stateVersion {
		return fmt.Errorf("unknown version %d", s.Version)
	}
	if s.Rules == nil {
		return errors.New("no list of rules")
	}
	seen := make(map[string]bool)
	for _, r := range s.Rules {
		switch {
		case r.App == "" || !r.Kind.valid() || !r.State.valid():
			return fmt.Errorf("rule %q has an unknown app, kind or state", r.ID)
		case r.ID != ruleID(r.App, r.Kind, r.Endpoint, r.field()):
			return fmt.Errorf("rule %q does not match its content", r.ID)
		case seen[r.ID]:
			return fmt.Errorf("rule %q is there twice", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}

// saveState replaces the saved state in one step, so that a crash leaves
// either the old or the new state.
func saveState(dir string, data []byte) error {
	tmp, err := os.CreateTemp(dir, stateFile+".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, stateFile)); err != nil {
		return err
	}
	// Makes the rename itself survive a power cut. The new state is in place
	// either way, so a file system without support for this is no error.
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
