package adminapi

import (
	"net/http"
	"net/netip"
	"slices"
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
		Address   string     `json:"address"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	network, err := blocklist.ParseNetwork(body.Address)
	if err != nil {
		return errorf(http.StatusBadRequest, "invalid_body", "address: %v", err)
	}
	if len(body.Reason) > maxReasonLength {
		return errorf(http.StatusBadRequest, "invalid_body", "reason can be at most %d bytes", maxReasonLength)
	}
	block := blocklist.Block{Network: network, Reason: body.Reason, CreatedBy: callerOf(r).name}
	if body.ExpiresAt != nil {
		if !body.ExpiresAt.After(time.Now()) {
			return errorf(http.StatusBadRequest, "invalid_body", "expires_at has already passed")
		}
		block.ExpiresAt = *body.ExpiresAt
	}

	created := false
	if slices.ContainsFunc(s.deps.TrustedProxies, func(p netip.Prefix) bool { return p.Overlaps(network) }) {
		err = errorf(http.StatusConflict, "trusted_proxy",
			"%s includes a trusted proxy, and blocking it could shut out everyone behind it", network)
	} else {
		block, created, err = s.deps.Blocks.Add(block)
	}
	s.audit(r, "block.add", "", network.String(), err)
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

func blockEvent(t events.Type, b blocklist.Block, r *http.Request) events.Event {
	e := events.Event{Type: t, Target: b.Network.String(), By: callerOf(r).name, Message: b.Reason}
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
		target = block.Network.String()
	}
	s.audit(r, "block.remove", "", target, err)
	if err != nil {
		return err
	}
	s.deps.Events.Add(blockEvent(events.BlockRemoved, block, r))
	writeJSON(w, http.StatusOK, block)
	return nil
}
