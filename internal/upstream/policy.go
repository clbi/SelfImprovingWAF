package upstream

import (
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/http"
	"time"
)

// pick chooses an upstream that has not been tried yet and counts the request as
// in flight on it. It returns nil when no healthy upstream is left.
func (p *Pool) pick(req *http.Request, tried map[*upstream]bool) *upstream {
	now := time.Now()
	var preferred, avoided []*upstream
	for _, b := range p.upstreams {
		if tried[b] || !b.isHealthy() {
			continue
		}
		if b.avoided(now) {
			avoided = append(avoided, b)
		} else {
			preferred = append(preferred, b)
		}
	}
	candidates := preferred
	if len(candidates) == 0 {
		candidates = avoided
	}
	if len(candidates) == 0 {
		return nil
	}

	// Choosing and counting under one lock keeps simultaneous requests from
	// all seeing the same upstream as the least busy one.
	p.mu.Lock()
	defer p.mu.Unlock()
	var b *upstream
	switch p.cfg.Policy {
	case LeastConn:
		b = leastConn(candidates)
	case Random:
		b = random(candidates)
	case IPHash:
		b = byHash(candidates, p.cfg.ClientKey(req))
	default:
		b = roundRobin(candidates)
	}
	b.inFlight.Add(1)
	return b
}

// roundRobin is the smooth weighted variant: an upstream with weight 2 gets every
// other turn next to two with weight 1, rather than two turns in a row.
func roundRobin(candidates []*upstream) *upstream {
	var best *upstream
	total := 0
	for _, b := range candidates {
		b.current += b.weight
		total += b.weight
		if best == nil || b.current > best.current {
			best = b
		}
	}
	best.current -= total
	return best
}

// leastConn takes the upstream with the fewest requests in flight per unit of
// weight, and takes turns between equals.
func leastConn(candidates []*upstream) *upstream {
	var ties []*upstream
	lowest := math.Inf(1)
	for _, b := range candidates {
		load := float64(b.inFlight.Load()) / float64(b.weight)
		if load < lowest {
			lowest, ties = load, ties[:0]
		}
		if load == lowest {
			ties = append(ties, b)
		}
	}
	return roundRobin(ties)
}

func random(candidates []*upstream) *upstream {
	total := 0
	for _, b := range candidates {
		total += b.weight
	}
	n := rand.IntN(total)
	for _, b := range candidates {
		if n -= b.weight; n < 0 {
			return b
		}
	}
	return candidates[len(candidates)-1]
}

// byHash uses weighted rendezvous hashing: when an upstream disappears, only the
// clients that were using it move.
func byHash(candidates []*upstream, key string) *upstream {
	var best *upstream
	highest := math.Inf(-1)
	for _, b := range candidates {
		h := fnv.New64a()
		h.Write([]byte(key))
		h.Write([]byte{0})
		h.Write([]byte(b.url.String()))
		// Map the hash to (0, 1).
		x := (float64(mix(h.Sum64())>>11) + 0.5) / (1 << 53)
		if score := -float64(b.weight) / math.Log(x); score > highest {
			highest, best = score, b
		}
	}
	return best
}

// mix spreads out FNV's weak high bits (the finalizer from SplitMix64).
func mix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}
