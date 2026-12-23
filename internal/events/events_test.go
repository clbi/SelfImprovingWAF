package events

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLogFollowsTheCursor(t *testing.T) {
	l := newLog(3)
	add := func(numbers ...int) {
		for _, n := range numbers {
			l.Add(Event{ID: strconv.Itoa(n), App: []string{"even", "odd"}[n%2]})
		}
	}
	read := func(cursor, app string, limit int, wantIDs string, more, missed bool) string {
		t.Helper()
		p, err := l.Page(cursor, app, limit)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, e := range p.Items {
			ids = append(ids, e.ID)
		}
		if got := strings.Join(ids, " "); got != wantIDs || p.More != more || p.Missed != missed {
			t.Errorf("got %q more=%v missed=%v, want %q %v %v", got, p.More, p.Missed, wantIDs, more, missed)
		}
		return p.NextCursor
	}

	start := read("", "", 10, "", false, false)
	add(1, 2)
	c := read(start, "", 1, "1", true, false)
	c = read(c, "", 1, "2", false, false)
	c = read(c, "", 1, "", false, false)
	add(3, 4, 5)
	read(c, "", 10, "3 4 5", false, false) // full, but nothing is lost
	read(start, "", 10, "3 4 5", false, true)
	read("", "even", 10, "4", false, false)
	if b := l.Read(0, "", 10); b.Missed != 2 || b.Next != 5 {
		t.Errorf("batch = %+v", b)
	}

	// A cursor from before a restart starts over instead of skipping events.
	old := c
	l = newLog(3)
	add(6)
	read(old, "", 10, "6", false, true)
	if _, err := l.Page("!", "", 1); err == nil {
		t.Error("a malformed cursor was accepted")
	}
}

func TestReadersAreWoken(t *testing.T) {
	l := NewLog()
	b := l.Read(0, "", 1)
	select {
	case <-b.Changed:
		t.Error("woken without an event")
	default:
	}
	l.Add(Event{Type: Started})
	select {
	case <-b.Changed:
	default:
		t.Error("not woken by an event")
	}
	e := l.Read(0, "", 1).Events[0]
	if e.ID == "" || e.Time.IsZero() || e.Severity != Notice {
		t.Errorf("event = %+v", e)
	}
}

func TestEventsAreFlatAndHaveALimitedSize(t *testing.T) {
	end := time.Now()
	e := Event{ExpiresAt: &end}
	v := reflect.ValueOf(&e).Elem()
	for i := range v.NumField() {
		if f := v.Field(i); f.Kind() == reflect.String && f.Type() == reflect.TypeFor[string]() {
			f.SetString(strings.Repeat("\x00", 100_000))
		}
	}
	l := NewLog()
	l.Add(e)
	data, err := json.Marshal(l.Read(0, "", 1).Events[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(data) >= 64<<10 {
		t.Errorf("the event became %d bytes", len(data))
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for name, value := range fields {
		switch value.(type) {
		case string, float64, bool:
		default:
			t.Errorf("%s is %T", name, value)
		}
	}
}
