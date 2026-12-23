package upstream

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func (h HealthCheck) withDefaults() HealthCheck {
	if h.Path == "" {
		h.Path = "/"
	}
	if h.Interval == 0 {
		h.Interval = 10 * time.Second
	}
	if h.Timeout == 0 {
		h.Timeout = 5 * time.Second
	}
	if h.HealthyAfter == 0 {
		h.HealthyAfter = 1
	}
	if h.UnhealthyAfter == 0 {
		h.UnhealthyAfter = 2
	}
	return h
}

func (p *Pool) probeLoop(ctx context.Context, b *upstream, check HealthCheck) {
	ticker := time.NewTicker(check.Interval)
	defer ticker.Stop()
	for {
		err := p.probe(ctx, b, check)
		if ctx.Err() != nil {
			return
		}
		b.record(err, check)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Pool) probe(ctx context.Context, b *upstream, check HealthCheck) error {
	ctx, cancel := context.WithTimeout(ctx, check.Timeout)
	defer cancel()
	target := strings.TrimSuffix(b.url.String(), "/") + check.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Host = check.Host
	req.Header.Set("User-Agent", "SelfImprovingWAF-health-check")
	// Use the transport directly, so that redirects are not followed.
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// Drain small answers so that the connection can be reused.
	io.CopyN(io.Discard, res.Body, 64<<10)

	ok := res.StatusCode >= 200 && res.StatusCode < 400
	if check.ExpectStatus != 0 {
		ok = res.StatusCode == check.ExpectStatus
	}
	if !ok {
		return fmt.Errorf("unexpected status %d", res.StatusCode)
	}
	return nil
}

// record updates the upstream after a probe. The very first probe decides on its
// own, so that an upstream that is down at startup is dropped at once.
func (b *upstream) record(err error, check HealthCheck) {
	b.mu.Lock()
	defer b.mu.Unlock()
	first := b.lastChecked.IsZero()
	b.lastChecked = time.Now()
	b.lastError = ""
	if err != nil {
		b.lastError = err.Error()
	}

	passed := err == nil
	if passed == b.healthy {
		b.streak = 0
		return
	}
	b.streak++
	needed := check.UnhealthyAfter
	if passed {
		needed = check.HealthyAfter
	}
	if first || b.streak >= needed {
		b.healthy = passed
		b.streak = 0
	}
}

func (b *upstream) isHealthy() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.healthy
}
