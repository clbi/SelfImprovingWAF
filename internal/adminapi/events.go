package adminapi

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What an event is about.
const (
	EventBlocked   = "blocked"   // the request was stopped
	EventSuspected = "suspected" // the request matched core rules but was let through
)

// Which part of the WAF reacted.
const (
	SourceCoreRules   = "core_rules"
	SourceLearnedRule = "learned_rule"
	SourceAccessRule  = "access_rule"
)

// Event is a request that the WAF reacted to. It has no values from the
// request except its path, since they can be sensitive.
type Event struct {
	// ID is also shown to the visitor when the request is blocked.
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	App    string    `json:"app"`
	Kind   string    `json:"kind"`
	Source string    `json:"source"`
	Client string    `json:"client"` // IP address
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Rules  []string  `json:"rules"`
	Fields []string  `json:"fields,omitempty"` // names of the inputs that matched
	Score  int       `json:"score,omitempty"`  // from the core rules
	// WouldBlock is set when only the app's detect mode let the request through.
	WouldBlock bool `json:"would_block,omitempty"`
}

const (
	defaultEventCapacity = 10_000
	// Visitors decide what is in an event, so its size must have a limit.
	maxEventText = 512
	maxEventList = 20
)

// EventLog keeps the latest events in memory. Use one for as long as the WAF
// runs, so that a reload loses nothing. It is safe for concurrent use.
type EventLog struct {
	run string // tells cursors from before a restart apart

	mu   sync.Mutex
	ring []Event // the event with number n is at n % len(ring)
	next uint64  // number of the next event
}

// NewEventLog returns an empty log.
func NewEventLog() *EventLog { return newEventLog(defaultEventCapacity) }

func newEventLog(capacity int) *EventLog {
	return &EventLog{run: rand.Text(), ring: make([]Event, capacity)}
}

// Add stores an event, in place of the oldest one when the log is full.
func (l *EventLog) Add(e Event) {
	for _, s := range []*string{&e.ID, &e.Client, &e.Method, &e.Path} {
		*s = shorten(*s)
	}
	e.Rules, e.Fields = shortenAll(e.Rules), shortenAll(e.Fields)
	e.Time = e.Time.UTC()

	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring[l.next%uint64(len(l.ring))] = e
	l.next++
}

// shorten copies, so that an event does not keep a whole request in memory.
func shorten(s string) string { return strings.Clone(s[:min(len(s), maxEventText)]) }

func shortenAll(list []string) []string {
	out := make([]string, 0, min(len(list), maxEventList))
	for _, s := range list[:min(len(list), maxEventList)] {
		out = append(out, shorten(s))
	}
	return out
}

// eventPage always has a cursor, so that a client can ask for what comes later.
type eventPage struct {
	Items      []Event `json:"items"`
	NextCursor string  `json:"next_cursor"`
	More       bool    `json:"more"`
	// Missed means that events after the given cursor are no longer kept.
	Missed bool `json:"missed"`
}

// after returns events that come after cursor, oldest first. An empty cursor
// means from the oldest event, and an empty app means all apps.
func (l *EventLog) after(cursor, app string, limit int) (eventPage, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	oldest := l.next - min(l.next, uint64(len(l.ring)))
	page := eventPage{Items: []Event{}}
	n := oldest
	if cursor != "" {
		run, number, err := parseEventCursor(cursor)
		if err != nil || run == l.run && number > l.next {
			return page, errorf(http.StatusBadRequest, "invalid_query", "the cursor is not valid")
		}
		if run == l.run && number >= oldest {
			n = number
		} else {
			page.Missed = true
		}
	}
	for ; n < l.next && len(page.Items) < limit; n++ {
		if e := l.ring[n%uint64(len(l.ring))]; app == "" || e.App == app {
			page.Items = append(page.Items, e)
		}
	}
	page.More = n < l.next
	page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(l.run + " " + strconv.FormatUint(n, 10)))
	return page, nil
}

func parseEventCursor(cursor string) (run string, number uint64, err error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", 0, err
	}
	run, digits, _ := strings.Cut(string(b), " ")
	number, err = strconv.ParseUint(digits, 10, 64)
	return run, number, err
}

func (s *API) getEvents(w http.ResponseWriter, r *http.Request) error {
	q, err := parseQuery(r, "app", "limit", "cursor")
	if err != nil {
		return err
	}
	limit, err := pageLimit(q)
	if err != nil {
		return err
	}
	app := q.Get("app")
	if app != "" && !slices.ContainsFunc(s.deps.Apps.Apps(), func(a App) bool { return a.Name == app }) {
		return errorf(http.StatusNotFound, "unknown_app", "there is no app named %q", app)
	}
	page, err := s.deps.Events.after(q.Get("cursor"), app, limit)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, page)
	return nil
}
