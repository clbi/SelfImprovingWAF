// Package blocklist refuses all requests from chosen addresses, or to chosen
// paths, until a set time or until they are unblocked.
package blocklist

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MaxBlocks is how many blocks can be in force at the same time.
const MaxBlocks = 10_000

// The widest networks that can be blocked, so that a mistake does not shut
// everyone out.
const (
	minBitsIPv4 = 8
	minBitsIPv6 = 16
)

var (
	// ErrNotFound means that there is no such block.
	ErrNotFound = errors.New("no such block")
	// ErrFull means that MaxBlocks are already in force.
	ErrFull = errors.New("too many blocks")
)

// Block is an address, a network or the start of a path that is refused.
type Block struct {
	// ID is made from what is blocked, so blocking it again gives the same ID.
	ID string `json:"id"`
	// Either Network or PathPrefix is set.
	Network    netip.Prefix `json:"network,omitzero"`
	PathPrefix string       `json:"path_prefix,omitempty"` // in lower case
	// App limits a PathPrefix to one app. Empty means all apps.
	App       string    `json:"app,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	// ExpiresAt is zero for a block that lasts until it is removed.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Refused counts the requests that were refused since the WAF started.
	Refused int64 `json:"refused"`
}

// Target is what is blocked, in words for a log.
func (b Block) Target() string {
	if b.PathPrefix != "" {
		return b.PathPrefix
	}
	return b.Network.String()
}

func (b Block) valid() bool {
	if b.PathPrefix != "" {
		p, err := ParsePathPrefix(b.PathPrefix)
		return err == nil && p == b.PathPrefix && !b.Network.IsValid()
	}
	return b.Network.IsValid() && b.Network == b.Network.Masked() && b.App == ""
}

// ParseNetwork reads a network such as 203.0.113.0/24, or a single address.
func ParseNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil || addr.Zone() != "" {
			return p, fmt.Errorf("%q is not an IP address or a network such as 203.0.113.0/24", s)
		}
		addr = addr.Unmap()
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, errors.New("write the network as an IPv4 network")
	}
	if least := map[bool]int{true: minBitsIPv4, false: minBitsIPv6}[p.Addr().Is4()]; p.Bits() < least {
		return p, fmt.Errorf("%s is too wide to block; the widest is /%d", p, least)
	}
	return p.Masked(), nil
}

type entry struct {
	Block
	refused *atomic.Int64
}

func (e *entry) expired(now time.Time) bool {
	return !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt)
}

// table is what requests are checked against. It is never changed.
type table struct {
	bits      []int // the prefix lengths in use
	byNetwork map[netip.Prefix]*entry
	paths     []*entry
	byID      map[string]*entry // all of them
}

// List holds the blocks and saves them to disk. It is safe for concurrent use.
type List struct {
	file string
	now  func() time.Time

	current atomic.Pointer[table]
	mu      sync.Mutex // one change at a time
}

type savedState struct {
	Version int     `json:"version"`
	Blocks  []Block `json:"blocks"`
}

// Open reads the blocks that were saved in dir, which is created if needed.
func Open(dir string) (*List, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("blocklist: %w", err)
	}
	l := &List{file: filepath.Join(dir, "blocks.json"), now: time.Now}
	data, err := os.ReadFile(l.file)
	if errors.Is(err, fs.ErrNotExist) {
		l.publish(nil)
		return l, nil
	}
	if err != nil {
		return nil, fmt.Errorf("blocklist: %w", err)
	}
	var saved savedState
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("blocklist: %s is corrupt: %w", l.file, err)
	}
	if saved.Version != 1 {
		return nil, fmt.Errorf("blocklist: %s has unknown version %d", l.file, saved.Version)
	}
	entries := map[string]*entry{}
	for _, b := range saved.Blocks {
		if !b.valid() || b.ID != blockID(b) {
			return nil, fmt.Errorf("blocklist: %s is corrupt: block %q is not valid", l.file, b.ID)
		}
		entries[b.ID] = &entry{Block: b, refused: new(atomic.Int64)}
	}
	l.publish(entries)
	return l, nil
}

func blockID(b Block) string {
	key := b.Target()
	if b.PathPrefix != "" {
		key += "\x00" + b.App
	}
	sum := sha256.Sum256([]byte(key))
	return "b_" + hex.EncodeToString(sum[:8])
}

func (l *List) publish(entries map[string]*entry) {
	t := &table{byNetwork: map[netip.Prefix]*entry{}, byID: entries}
	for _, e := range entries {
		if e.PathPrefix != "" {
			t.paths = append(t.paths, e)
			continue
		}
		t.byNetwork[e.Network] = e
		if bits := e.Network.Bits(); !slices.Contains(t.bits, bits) {
			t.bits = append(t.bits, bits)
		}
	}
	l.current.Store(t)
}

// live copies the entries that have not expired.
func (l *List) live() map[string]*entry {
	entries := maps.Clone(l.current.Load().byID)
	now := l.now()
	maps.DeleteFunc(entries, func(_ string, e *entry) bool { return e.expired(now) })
	if entries == nil {
		entries = map[string]*entry{}
	}
	return entries
}

// Blocks returns the blocks in force.
func (l *List) Blocks() []Block {
	var out []Block
	for _, e := range l.live() {
		out = append(out, e.snapshot())
	}
	slices.SortFunc(out, func(a, b Block) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (e *entry) snapshot() Block {
	b := e.Block
	b.Refused = e.refused.Load()
	return b
}

// Add blocks b.Network, which must come from ParseNetwork, or b.PathPrefix,
// which must come from ParsePathPrefix. If it is already blocked, the new reason and end replace the old ones, and created is false.
func (l *List) Add(b Block) (block Block, created bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.live()
	b.ID, b.CreatedAt, b.ExpiresAt, b.Refused = blockID(b), l.now().UTC(), b.ExpiresAt.UTC(), 0
	e := &entry{Block: b, refused: new(atomic.Int64)}
	if old := entries[b.ID]; old != nil {
		e.refused = old.refused
	} else if created = true; len(entries) >= MaxBlocks {
		return Block{}, false, ErrFull
	}
	entries[b.ID] = e
	if err := l.save(entries); err != nil {
		return Block{}, false, err
	}
	l.publish(entries)
	return e.snapshot(), created, nil
}

// Remove unblocks the block with the given ID, and returns what it was.
func (l *List) Remove(id string) (Block, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.live()
	e := entries[id]
	if e == nil {
		return Block{}, ErrNotFound
	}
	delete(entries, id)
	if err := l.save(entries); err != nil {
		return Block{}, err
	}
	l.publish(entries)
	return e.snapshot(), nil
}

// save replaces the file in one step, so that a crash leaves either the old or
// the new blocks.
func (l *List) save(entries map[string]*entry) error {
	state := savedState{Version: 1, Blocks: []Block{}}
	for _, e := range entries {
		state.Blocks = append(state.Blocks, e.Block)
	}
	slices.SortFunc(state.Blocks, func(a, b Block) int { return cmp.Compare(a.ID, b.ID) })
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.file), "blocks.tmp-*") // mode 0600
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	_, err = io.Copy(tmp, bytes.NewReader(data))
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), l.file)
	}
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	return nil
}

func (l *List) match(addr netip.Addr) *entry {
	t := l.current.Load()
	for _, bits := range t.bits {
		// Fails when a longer IPv6 network is tried on an IPv4 address.
		network, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if e := t.byNetwork[network]; e != nil && !e.expired(l.now()) {
			return e
		}
	}
	return nil
}

// matchPath returns the block that refuses a path in an app. If it cannot be
// told what the path leads to, any block in the app refuses it.
func (l *List) matchPath(app, escaped string) *entry {
	now := l.now()
	var paths []string
	clear := true
	for _, e := range l.current.Load().paths {
		if e.App != "" && e.App != app || e.expired(now) {
			continue
		}
		if paths == nil && clear {
			paths, clear = readings(escaped)
		}
		if !clear || slices.ContainsFunc(paths, func(p string) bool { return strings.HasPrefix(p, e.PathPrefix) }) {
			return e
		}
	}
	return nil
}

// Middleware refuses requests to app from blocked addresses, and to blocked
// paths. It must see the path as the visitor sent it. The address is taken
// from RemoteAddr, so trusted proxies must be resolved before it. An address in
// never is let through even if it is blocked: when a trusted proxy does not say
// who the visitor is, RemoteAddr is the proxy's own address, and refusing it
// could shut out everyone behind it.
func (l *List) Middleware(app string, never []netip.Prefix, log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An address that cannot be read cannot be blocked either.
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		addr := remote.Addr().Unmap().WithZone("")
		e := l.match(addr)
		if e != nil && slices.ContainsFunc(never, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			e = nil
		}
		what := "Requests from your address are blocked"
		if e == nil {
			e, what = l.matchPath(app, r.URL.EscapedPath()), "This page is blocked"
		}
		if e == nil {
			next.ServeHTTP(w, r)
			return
		}
		e.refused.Add(1)
		log.Info("request refused by a block", "client", addr.String(), "block", e.ID)
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "%s. Reference: %s\n", what, e.ID)
	})
}
