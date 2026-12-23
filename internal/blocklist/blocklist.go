// Package blocklist refuses all requests from chosen addresses, until a set
// time or until they are unblocked.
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

// Block is an address or a network that is refused.
type Block struct {
	// ID is made from the network, so blocking it again gives the same ID.
	ID        string       `json:"id"`
	Network   netip.Prefix `json:"network"`
	Reason    string       `json:"reason,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	CreatedBy string       `json:"created_by"`
	// ExpiresAt is zero for a block that lasts until it is removed.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Refused counts the requests that were refused since the WAF started.
	Refused int64 `json:"refused"`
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
	entries := map[netip.Prefix]*entry{}
	for _, b := range saved.Blocks {
		if !b.Network.IsValid() || b.Network != b.Network.Masked() || b.ID != blockID(b.Network) {
			return nil, fmt.Errorf("blocklist: %s is corrupt: block %q is not valid", l.file, b.ID)
		}
		entries[b.Network] = &entry{Block: b, refused: new(atomic.Int64)}
	}
	l.publish(entries)
	return l, nil
}

func blockID(network netip.Prefix) string {
	sum := sha256.Sum256([]byte(network.String()))
	return "b_" + hex.EncodeToString(sum[:8])
}

func (l *List) publish(entries map[netip.Prefix]*entry) {
	t := &table{byNetwork: entries}
	for network := range entries {
		if !slices.Contains(t.bits, network.Bits()) {
			t.bits = append(t.bits, network.Bits())
		}
	}
	l.current.Store(t)
}

// live copies the entries that have not expired.
func (l *List) live() map[netip.Prefix]*entry {
	entries := maps.Clone(l.current.Load().byNetwork)
	now := l.now()
	maps.DeleteFunc(entries, func(_ netip.Prefix, e *entry) bool { return e.expired(now) })
	if entries == nil {
		entries = map[netip.Prefix]*entry{}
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

// Add blocks b.Network, which must come from ParseNetwork. If it is already
// blocked, the new reason and end replace the old ones, and created is false.
func (l *List) Add(b Block) (block Block, created bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.live()
	b.ID, b.CreatedAt, b.ExpiresAt, b.Refused = blockID(b.Network), l.now().UTC(), b.ExpiresAt.UTC(), 0
	e := &entry{Block: b, refused: new(atomic.Int64)}
	if old := entries[b.Network]; old != nil {
		e.refused = old.refused
	} else if created = true; len(entries) >= MaxBlocks {
		return Block{}, false, ErrFull
	}
	entries[b.Network] = e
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
	for network, e := range entries {
		if e.ID == id {
			delete(entries, network)
			if err := l.save(entries); err != nil {
				return Block{}, err
			}
			l.publish(entries)
			return e.snapshot(), nil
		}
	}
	return Block{}, ErrNotFound
}

// save replaces the file in one step, so that a crash leaves either the old or
// the new blocks.
func (l *List) save(entries map[netip.Prefix]*entry) error {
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

// Middleware refuses requests from blocked addresses. The address is taken
// from RemoteAddr, so trusted proxies must be resolved before it. An address in
// never is let through even if it is blocked: when a trusted proxy does not say
// who the visitor is, RemoteAddr is the proxy's own address, and refusing it
// could shut out everyone behind it.
func (l *List) Middleware(never []netip.Prefix, log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An address that cannot be read cannot be blocked either.
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		addr := remote.Addr().Unmap().WithZone("")
		e := l.match(addr)
		if e == nil || slices.ContainsFunc(never, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			next.ServeHTTP(w, r)
			return
		}
		e.refused.Add(1)
		log.Info("request refused from a blocked address", "client", addr.String(), "block", e.ID)
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "Requests from your address are blocked. Reference: %s\n", e.ID)
	})
}
