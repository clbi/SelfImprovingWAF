package adminapi

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

const maxReasonLength = 500

func (s *API) getBlocks(w http.ResponseWriter, r *http.Request) error {
	q, err := parseQuery(r, "limit", "cursor")
	if err != nil {
		return err
	}
	p, err := paginate(q, s.deps.Blocks.Blocks(), func(b blocklist.Block) string { return timeKey(b.CreatedAt, b.ID) }, true)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) addBlock(w http.ResponseWriter, r *http.Request) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	var body struct {
		Address    string     `json:"address"`
		PathPrefix string     `json:"path_prefix"`
		App        string     `json:"app"`
		Force      bool       `json:"force"`
		Reason     string     `json:"reason"`
		ExpiresAt  *time.Time `json:"expires_at"`
	}
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	block := blocklist.Block{App: body.App, Reason: body.Reason, CreatedBy: callerOf(r).name}
	var err error
	switch {
	case (body.Address == "") == (body.PathPrefix == ""):
		return errorf(http.StatusBadRequest, "invalid_body", "give either address or path_prefix")
	case body.PathPrefix != "":
		if block.PathPrefix, err = blocklist.ParsePathPrefix(body.PathPrefix); err != nil {
			return errorf(http.StatusBadRequest, "invalid_body", "path_prefix: %v", err)
		}
	case body.App != "" || body.Force:
		return errorf(http.StatusBadRequest, "invalid_body", "app and force only go with path_prefix; an address is blocked for all apps")
	default:
		if block.Network, err = blocklist.ParseNetwork(body.Address); err != nil {
			return errorf(http.StatusBadRequest, "invalid_body", "address: %v", err)
		}
	}
	if len(body.Reason) > maxReasonLength {
		return errorf(http.StatusBadRequest, "invalid_body", "reason can be at most %d bytes", maxReasonLength)
	}
	if body.ExpiresAt != nil {
		if !body.ExpiresAt.After(time.Now()) {
			return errorf(http.StatusBadRequest, "invalid_body", "expires_at has already passed")
		}
		block.ExpiresAt = *body.ExpiresAt
	}

	created := false
	if err = s.checkBlock(r.Context(), block, body.Force); err == nil {
		// The request to block is kept for the log if it fails.
		var added blocklist.Block
		if added, created, err = s.deps.Blocks.Add(block); err == nil {
			block = added
		}
	}
	s.audit(r, "block.add", block.App, block.Target(), err)
	if err != nil {
		return err
	}
	s.deps.Events.Add(blockEvent(events.BlockAdded, block, r))
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, block)
	return nil
}

// checkBlock stops blocks that would shut out more than was probably meant.
func (s *API) checkBlock(ctx context.Context, b blocklist.Block, force bool) error {
	if b.PathPrefix == "" {
		if slices.ContainsFunc(s.deps.TrustedProxies, func(p netip.Prefix) bool { return p.Overlaps(b.Network) }) {
			return errorf(http.StatusConflict, "trusted_proxy",
				"%s includes a trusted proxy, and blocking it could shut out everyone behind it", b.Network)
		}
		return nil
	}
	found := false
	for _, app := range s.deps.Apps.Apps() {
		if b.App != "" && b.App != app.Name {
			continue
		}
		found = true
		if force {
			continue
		}
		m, err := s.deps.Map.Map(ctx, app.Name)
		if err != nil {
			return err
		}
		for _, e := range m.Endpoints {
			// The map has no slash at the end of a path, but the visitor may.
			if e.Requests > 0 && strings.HasPrefix(strings.ToLower(e.Path)+"/", b.PathPrefix) {
				return errorf(http.StatusConflict, "path_in_use",
					"visitors of the app %s use %s %s, which this would block; send force to block it anyway", app.Name, e.Method, e.Path)
			}
		}
	}
	if !found && b.App != "" {
		return errorf(http.StatusNotFound, "unknown_app", "no such app")
	}
	return nil
}

func blockEvent(t events.Type, b blocklist.Block, r *http.Request) events.Event {
	e := events.Event{Type: t, App: b.App, Target: b.Target(), By: callerOf(r).name, Message: b.Reason}
	if !b.ExpiresAt.IsZero() {
		e.ExpiresAt = &b.ExpiresAt
	}
	return e
}

func (s *API) removeBlock(w http.ResponseWriter, r *http.Request) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	if err := decodeBody(r, &struct{}{}); err != nil {
		return err
	}
	block, err := s.deps.Blocks.Remove(r.PathValue("id"))
	target := r.PathValue("id")
	if err == nil {
		target = block.Target()
	}
	s.audit(r, "block.remove", block.App, target, err)
	if err != nil {
		return err
	}
	s.deps.Events.Add(blockEvent(events.BlockRemoved, block, r))
	writeJSON(w, http.StatusOK, block)
	return nil
}
