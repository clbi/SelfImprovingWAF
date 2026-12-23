package appmap

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
)

// Config is how the learning of one app works. Zero values mean the defaults.
type Config struct {
	App string
	// Dir is where the map and the examples are kept, one directory for each
	// app. When it is empty nothing is written to disk.
	Dir string
	// MinSources is how many independent sources must show something before it
	// counts as normal. A source is a visitor's network: a /24 for public IPv4,
	// a /48 for public IPv6 and a single address for private ones. Default 3.
	MinSources int
	// MinRequests is how many accepted requests an endpoint must have had
	// before it is learned. Default 20.
	MinRequests int
	// MaxEndpoints limits the size of the map. Default 2000.
	MaxEndpoints int
	// ExamplesPerEndpoint limits the stored examples. Default 50, and a
	// negative number turns examples off.
	ExamplesPerEndpoint int
	// Retention is how long examples and values are kept after they were last
	// seen. Default 30 days.
	Retention time.Duration
	// MaxBody is how much of a request body is inspected. Default
	// DefaultMaxBody.
	MaxBody int
	// Suspicious reports whether something else, such as the core rules, has
	// flagged the request. Nothing is learned from those.
	Suspicious func(*http.Request) bool
	Log        *slog.Logger
}

func (c Config) withDefaults() Config {
	c.MinSources = cmp.Or(max(c.MinSources, 0), 3)
	c.MinRequests = cmp.Or(max(c.MinRequests, 0), 20)
	c.MaxEndpoints = cmp.Or(max(c.MaxEndpoints, 0), 2000)
	c.ExamplesPerEndpoint = cmp.Or(c.ExamplesPerEndpoint, 50)
	c.Retention = cmp.Or(max(c.Retention, 0), 30*24*time.Hour)
	c.MaxBody = cmp.Or(max(c.MaxBody, 0), DefaultMaxBody)
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	return c
}

const (
	queueLength   = 1024
	saveInterval  = time.Minute
	pruneInterval = time.Hour
)

// Learner learns one app. All methods are safe for concurrent use.
type Learner struct {
	cfg   Config
	core  *core
	close func() error
}

// core is what Learners that are open on the same directory share. A reload
// opens the new Learner before it closes the old one, and both must then work
// on the same map.
type core struct {
	dir   string
	users int // guarded by openMu
	queue chan observation
	// idle can be received from whenever nothing is being learned.
	idle chan struct{}
	stop chan struct{}
	done chan struct{}

	mu       sync.Mutex
	cfg      Config
	salt     []byte
	matcher  *Matcher
	examples map[*Endpoint][]*Example
	skipped  map[string]int64
	updated  time.Time
	dirty    bool
	saveErr  error
}

var (
	openMu sync.Mutex
	opened = map[string]*core{}
)

// Open starts learning, from what is already in cfg.Dir. A file that can't be
// read is an error, never an empty map. Several Learners may be open on the
// same directory at once: they share one map, with the settings of the latest.
func Open(cfg Config) (*Learner, error) {
	cfg = cfg.withDefaults()
	dir := cfg.Dir
	if dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		dir = abs
	}
	openMu.Lock()
	defer openMu.Unlock()
	c := opened[dir]
	if dir == "" || c == nil {
		c = &core{
			dir:      dir,
			queue:    make(chan observation, queueLength),
			idle:     make(chan struct{}),
			stop:     make(chan struct{}),
			done:     make(chan struct{}),
			cfg:      cfg,
			salt:     make([]byte, 16),
			matcher:  (&Map{}).Matcher(),
			examples: map[*Endpoint][]*Example{},
			skipped:  map[string]int64{},
		}
		rand.Read(c.salt)
		if err := c.load(); err != nil {
			return nil, fmt.Errorf("open the map of %s: %w", cfg.App, err)
		}
		if dir != "" {
			opened[dir] = c
		}
		go c.run()
	}
	c.users++
	c.mu.Lock()
	c.cfg = cfg
	for _, e := range c.matcher.exact {
		c.settle(e)
	}
	c.mu.Unlock()
	return &Learner{cfg: cfg, core: c, close: sync.OnceValue(c.release)}, nil
}

// Close stops learning and saves the map, unless another Learner is still open
// on the same directory. Requests in progress may go on, but are not learned.
func (l *Learner) Close() error { return l.close() }

func (c *core) release() error {
	openMu.Lock()
	defer openMu.Unlock()
	c.users--
	if c.users > 0 {
		return nil
	}
	close(c.stop)
	<-c.done
	if c.dir != "" {
		delete(opened, c.dir)
	}
	return c.save()
}

func (c *core) run() {
	defer close(c.done)
	saves := time.NewTicker(saveInterval)
	defer saves.Stop()
	prunes := time.NewTicker(pruneInterval)
	defer prunes.Stop()
	for {
		select {
		case o := <-c.queue:
			c.learn(o)
		case c.idle <- struct{}{}:
		case now := <-prunes.C:
			c.prune(now)
		case <-saves.C:
			// Logged once for each problem, not every minute.
			if err := c.save(); err != nil && (c.saveErr == nil || c.saveErr.Error() != err.Error()) {
				c.log().Error("the map could not be saved", "error", err)
				c.saveErr = err
			} else if err == nil {
				c.saveErr = nil
			}
		case <-c.stop:
			for {
				select {
				case o := <-c.queue:
					c.learn(o)
				default:
					return
				}
			}
		}
	}
}

func (c *core) log() *slog.Logger {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Log
}

// Snapshot returns a copy of the map as it is now.
func (l *Learner) Snapshot() *Map {
	c := l.core
	c.mu.Lock()
	defer c.mu.Unlock()
	m := &Map{App: c.cfg.App, UpdatedAt: c.updated, Skipped: map[string]int64{}}
	for k, v := range c.skipped {
		m.Skipped[k] = v
	}
	for _, e := range c.sorted() {
		m.Endpoints = append(m.Endpoints, e.public())
	}
	return m
}

// RecordFinding adds something the scanner found to the map. A finding with
// status 404 or 410 removes an earlier one for the same address.
func (l *Learner) RecordFinding(f Finding) error {
	r, err := http.NewRequest(cmp.Or(f.Method, http.MethodGet), f.Path, nil)
	if err != nil {
		return fmt.Errorf("finding: %w", err)
	}
	req := ReadRequest(r, 0)
	if len(req.Problems) > 0 {
		return errors.New("finding: " + string(req.Problems[0]))
	}
	f.Method = req.Method
	f.Path = joinTemplate(req.template)
	if f.FoundAt.IsZero() {
		f.FoundAt = time.Now()
	}
	if t := []rune(f.Title); len(t) > 200 {
		f.Title = string(t[:200])
	}

	c := l.core
	c.mu.Lock()
	defer c.mu.Unlock()
	c.touch(f.FoundAt)
	// Not found through a {name}: what the scanner finds is shown by itself.
	e := c.matcher.exact[endpointKey(f.Method, f.Path)]
	if f.Status == http.StatusNotFound || f.Status == http.StatusGone {
		if e != nil {
			e.Scan = nil
			if e.Seen.Count == 0 && e.State != StateRelearning {
				c.drop(e)
			}
		}
		return nil
	}
	if e == nil {
		if e = c.create(f.Method, req.template); e == nil {
			return errors.New("finding: the map is full")
		}
	}
	e.Scan = &f
	c.settle(e)
	return nil
}

// Relearn forgets what was learned about the endpoints at the given paths, for
// all methods, because the app has changed there. A path is an address or a
// template. The endpoints stay on the map as StateRelearning until they are
// learned again. Relearn returns those that were affected.
func (l *Learner) Relearn(paths ...string) []string {
	c := l.core
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var affected []string
	for _, p := range paths {
		r, err := http.NewRequest(http.MethodGet, p, nil)
		if err != nil {
			continue
		}
		segs := ReadRequest(r, 0).template
		for _, e := range c.sorted() {
			if e.Path != p && c.matcher.find(e.Method, segs) != e {
				continue
			}
			if e.LearningSince.Equal(now) {
				continue
			}
			if e.Seen.Count == 0 {
				// Nothing to forget, but learning must not appear to have
				// started before this update.
				if !e.LearningSince.IsZero() {
					e.LearningSince = now
					c.touch(now)
				}
				continue
			}
			if e.Seen.Confirmed {
				e.State = StateRelearning
			}
			e.LearningSince = now
			e.Seen, e.Fields, e.Behaviour = Evidence{}, nil, Behaviour{}
			delete(c.examples, e)
			affected = append(affected, endpointKey(e.Method, e.Path))
		}
	}
	if len(affected) > 0 {
		c.touch(now)
	}
	return affected
}

// Example is a stored request, with sensitive values masked. It is always one
// that the app accepted and that did not look like an attack.
type Example struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	// Source tells examples from different sources apart, without telling who
	// they are.
	Source string `json:"source"`
	Method string `json:"method"`
	// Path is the template of the endpoint. The values are among Inputs.
	Path      string         `json:"path"`
	Status    int            `json:"status"`
	MediaType string         `json:"mediaType,omitempty"`
	Inputs    []ExampleInput `json:"inputs,omitempty"`
}

// ExampleInput is one value in an example.
type ExampleInput struct {
	Location Location `json:"location"`
	Name     string   `json:"name"`
	Kind     Kind     `json:"kind"`
	// Value is empty when Masked is set, and Length is then rounded up.
	Value  string `json:"value,omitempty"`
	Length int    `json:"length"`
	Masked bool   `json:"masked,omitempty"`
}

// Examples returns the stored examples for an endpoint, newest last. An empty
// method and path returns all of them.
func (l *Learner) Examples(method, path string) []Example {
	c := l.core
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Example
	for _, e := range c.sorted() {
		if (method == "" && path == "") || (e.Method == method && e.Path == path) {
			for _, ex := range c.examples[e] {
				out = append(out, ex.clone())
			}
		}
	}
	return out
}

// DeleteExamples deletes the stored examples for an endpoint, or all of them
// when method and path are empty, both from memory and from disk. It returns
// how many there were.
func (l *Learner) DeleteExamples(method, path string) (int, error) {
	c := l.core
	n := 0
	c.mu.Lock()
	for e, list := range c.examples {
		if (method == "" && path == "") || (e.Method == method && e.Path == path) {
			n += len(list)
			delete(c.examples, e)
		}
	}
	c.dirty = true
	c.mu.Unlock()
	return n, c.save()
}

func (c *core) touch(now time.Time) {
	c.dirty = true
	if now.After(c.updated) {
		c.updated = now
	}
}

// source identifies the network a request came from, as a salted hash.
func (c *core) source(remoteAddr string) uint64 {
	key := remoteAddr
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		addr := ap.Addr().Unmap().WithZone("")
		bits := addr.BitLen()
		if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
			bits = 24
			if addr.Is6() {
				bits = 48
			}
		}
		if p, err := addr.Prefix(bits); err == nil {
			key = p.String()
		}
	}
	sum := sha256.Sum256(append(append([]byte{}, c.salt...), key...))
	return binary.BigEndian.Uint64(sum[:])
}
