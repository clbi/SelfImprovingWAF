// Package events keeps the latest things that happened in the WAF, for other
// systems to follow through the admin API or as syslog.
package events

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Type says what happened.
type Type string

const (
	RequestBlocked   Type = "request_blocked"
	RequestSuspected Type = "request_suspected" // matched core rules, but was let through
	BlockAdded       Type = "block_added"
	BlockRemoved     Type = "block_removed"
	RuleChanged      Type = "rule_changed"
	ScanStarted      Type = "scan_started"
	ScanFinished     Type = "scan_finished"
	ConfigChanged    Type = "config_changed"
	LoginFailed      Type = "login_failed"
	Started          Type = "waf_started"
	Stopped          Type = "waf_stopped"
	// Request is any request. These are only sent as syslog, and only if the
	// configuration asks for them.
	Request Type = "request"
)

// Severity uses the names from syslog.
type Severity string

const (
	Warning Severity = "warning"
	Notice  Severity = "notice"
	Info    Severity = "info"
)

func (t Type) severity() Severity {
	switch t {
	case RequestBlocked, LoginFailed:
		return Warning
	case ScanStarted, ScanFinished, Request:
		return Info
	}
	return Notice
}

// Which part of the WAF reacted to a request.
const (
	SourceCoreRules   = "core_rules"
	SourceLearnedRule = "learned_rule"
	SourceAccessRule  = "access_rule"
)

// Event is a flat object, so that any log system can read it. About a request it
// has no query string, body, cookies or other headers than Host and User-Agent,
// since they can hold secrets.
type Event struct {
	// ID is unique. For a blocked request it is also shown to the visitor.
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Type     Type      `json:"event"`
	Severity Severity  `json:"severity"`
	App      string    `json:"app,omitempty"`

	// About a request.
	Source     string `json:"source,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"` // also for a failed login
	Method     string `json:"method,omitempty"`
	VHost      string `json:"vhost,omitempty"`
	URI        string `json:"uri,omitempty"` // the path, without the query string
	Status     int    `json:"status,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	RuleID     string `json:"rule_id,omitempty"` // several are separated by commas
	Fields     string `json:"fields,omitempty"`  // names of the inputs that matched, likewise
	Score      int    `json:"score,omitempty"`   // from the core rules
	WouldBlock bool   `json:"would_block,omitempty"`

	// About a change.
	Action    string     `json:"action,omitempty"` // what happened to a rule, such as approved
	Target    string     `json:"target,omitempty"` // such as the blocked network
	By        string     `json:"by,omitempty"`
	Client    string     `json:"client,omitempty"` // the admin API client that decided on a rule
	Actor     string     `json:"actor,omitempty"`  // who decided according to that client, not verified
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Message   string     `json:"message,omitempty"`
}

const (
	defaultCapacity = 10_000
	// Visitors decide what is in an event, so its size must have a limit. Even
	// if JSON has to escape every byte, an event stays below 64 KiB.
	maxText = 512
)

// Log keeps the latest events in memory. Use one for as long as the WAF runs, so
// that a reload loses nothing. It is safe for concurrent use.
type Log struct {
	run string // tells cursors from before a restart apart

	mu      sync.Mutex
	ring    []Event       // the event with number n is at n % len(ring)
	next    uint64        // number of the next event
	changed chan struct{} // closed when an event is added
}

// NewLog returns an empty log.
func NewLog() *Log { return newLog(defaultCapacity) }

func newLog(capacity int) *Log {
	return &Log{run: rand.Text(), ring: make([]Event, capacity), changed: make(chan struct{})}
}

// Add stores an event, in place of the oldest one when the log is full. ID, Time
// and Severity are filled in if they are missing.
func (l *Log) Add(e Event) {
	if e.ID == "" {
		e.ID = rand.Text()
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	if e.Severity == "" {
		e.Severity = e.Type.severity()
	}
	for _, s := range []*string{&e.ID, &e.App, &e.Source, &e.ClientIP, &e.Method, &e.VHost, &e.URI, &e.UserAgent,
		&e.RuleID, &e.Fields, &e.Action, &e.Target, &e.By, &e.Client, &e.Actor, &e.Message} {
		// Copied, so that an event does not keep a whole request in memory.
		*s = strings.Clone((*s)[:min(len(*s), maxText)])
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring[l.next%uint64(len(l.ring))] = e
	l.next++
	close(l.changed)
	l.changed = make(chan struct{})
}

// Batch is a part of the log.
type Batch struct {
	Events []Event
	// Next is the number to continue from.
	Next uint64
	// More means that there are already events after these.
	More bool
	// Missed is how many of the events asked for are no longer kept.
	Missed uint64
	// Changed is closed when the next event is added after this was read.
	Changed <-chan struct{}
}

// Read returns up to limit events from number from, oldest first. An empty app
// means all apps.
func (l *Log) Read(from uint64, app string, limit int) Batch {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.read(from, app, limit)
}

func (l *Log) oldest() uint64 { return l.next - min(l.next, uint64(len(l.ring))) }

func (l *Log) read(from uint64, app string, limit int) Batch {
	b := Batch{Events: []Event{}, Next: from, Changed: l.changed}
	if oldest := l.oldest(); from < oldest {
		b.Missed, b.Next = oldest-from, oldest
	}
	for ; b.Next < l.next && len(b.Events) < limit; b.Next++ {
		if e := l.ring[b.Next%uint64(len(l.ring))]; app == "" || e.App == app {
			b.Events = append(b.Events, e)
		}
	}
	b.More = b.Next < l.next
	return b
}

// Page is a part of the log for a client that keeps its place with a cursor.
type Page struct {
	Items      []Event `json:"items"`
	NextCursor string  `json:"next_cursor"`
	More       bool    `json:"more"`
	// Missed means that events after the given cursor are no longer kept.
	Missed bool `json:"missed"`
}

// ErrCursor means that a cursor did not come from this WAF.
var ErrCursor = errors.New("the cursor is not valid")

// Page returns the events after cursor. An empty cursor means from the oldest.
func (l *Log) Page(cursor, app string, limit int) (Page, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	from, restarted := l.oldest(), false
	if cursor != "" {
		run, number, err := parseCursor(cursor)
		switch {
		case err != nil || run == l.run && number > l.next:
			return Page{}, ErrCursor
		case run == l.run:
			from = number
		default:
			restarted = true
		}
	}
	b := l.read(from, app, limit)
	return Page{
		Items: b.Events, More: b.More, Missed: restarted || b.Missed > 0,
		NextCursor: base64.RawURLEncoding.EncodeToString([]byte(l.run + " " + strconv.FormatUint(b.Next, 10))),
	}, nil
}

func parseCursor(cursor string) (run string, number uint64, err error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", 0, err
	}
	run, digits, _ := strings.Cut(string(b), " ")
	number, err = strconv.ParseUint(digits, 10, 64)
	return run, number, err
}
