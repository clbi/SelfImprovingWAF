// Package syslog sends events to a log server as RFC 5424 messages over TLS,
// framed as in RFC 5425.
package syslog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/events"
)

const (
	facility     = 16 // local0
	dialTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
	batchSize    = 100
)

// The wait after a failure doubles from min to max. Variables for the tests.
var (
	minWait = time.Second
	maxWait = time.Minute
)

// Config says where to send.
type Config struct {
	Address string // host:port
	AppName string
	// CAFile has the roots to trust instead of the system's.
	CAFile string
	// CertFile and KeyFile identify the WAF, if the server wants that.
	CertFile string
	KeyFile  string
}

// TLS reads the files.
func (c Config) TLS() (*tls.Config, error) {
	host, _, err := net.SplitHostPort(c.Address)
	if err != nil {
		return nil, fmt.Errorf("syslog: %w", err)
	}
	out := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("syslog: %w", err)
		}
		out.RootCAs = x509.NewCertPool()
		if !out.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("syslog: %s has no certificate", c.CAFile)
		}
	}
	if c.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("syslog: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}
	return out, nil
}

// Sender follows an event log. What cannot be sent stays in the log and is sent
// when the server answers again, as long as the log still has it.
type Sender struct {
	cfg    Config
	events *events.Log
	log    *slog.Logger
	host   string

	next     uint64        // only used by run, and by others after done
	finish   chan struct{} // closed when run should stop after the last event
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	conn     net.Conn
	hungUp   chan struct{} // closed when the server ends conn
	reported bool          // the current outage is in the log
	lost     uint64        // events that are gone, but not in the log yet
	lostSaid time.Time     // when the log last told about lost events
}

// Start sends the events from number from and on in the background.
func Start(cfg Config, list *events.Log, from uint64, log *slog.Logger) *Sender {
	host, _ := os.Hostname()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Sender{
		cfg: cfg, events: list, log: log.With("syslog", cfg.Address), host: headerField(host, 255),
		next: from, finish: make(chan struct{}), ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	go s.run()
	return s
}

// Stop ends the sending at once and returns the number of the first event that
// was not sent.
func (s *Sender) Stop() uint64 {
	s.cancel()
	<-s.done
	return s.next
}

// Finish sends what is left and stops. It gives up at the first failure, or
// when ctx ends.
func (s *Sender) Finish(ctx context.Context) {
	close(s.finish)
	select {
	case <-s.done:
	case <-ctx.Done():
		s.Stop()
	}
}

func (s *Sender) finishing() bool {
	select {
	case <-s.finish:
		return true
	default:
		return false
	}
}

func (s *Sender) run() {
	defer close(s.done)
	defer s.hangUp()
	defer s.countLost(0, true)
	wait := minWait
	for s.ctx.Err() == nil {
		// Checked before reading, so that nothing added before Finish is left.
		finishing := s.finishing()
		batch := s.events.Read(s.next, "", batchSize)
		s.next += batch.Missed // counted once, even if the sending fails
		s.countLost(batch.Missed, false)
		if len(batch.Events) == 0 {
			if finishing {
				return
			}
			select {
			case <-s.ctx.Done():
			case <-s.finish:
			case <-batch.Changed:
			case <-s.hungUp:
				s.hangUp()
			}
			continue
		}
		err := s.send(batch.Events)
		if err == nil {
			s.next, wait = batch.Next, minWait
			if s.reported {
				s.log.Info("events are sent to the log server again")
				s.reported = false
			}
			continue
		}
		s.hangUp()
		if s.ctx.Err() != nil {
			return
		}
		if !s.reported {
			s.log.Error("events cannot be sent to the log server, will keep trying", "error", err)
			s.reported = true
		}
		if finishing {
			return
		}
		select {
		case <-s.ctx.Done():
		case <-s.finish: // one last try
		case <-time.After(wait):
		}
		wait = min(2*wait, maxWait)
	}
}

// countLost tells about lost events, but not so often that it floods the log
// when the server is too slow.
func (s *Sender) countLost(n uint64, now bool) {
	s.lost += n
	if s.lost > 0 && (now || time.Since(s.lostSaid) >= time.Minute) {
		s.log.Warn("events were lost before they could be sent to the log server", "events", s.lost)
		s.lost, s.lostSaid = 0, time.Now()
	}
}

func (s *Sender) send(list []events.Event) error {
	select {
	case <-s.hungUp:
		s.hangUp()
	default:
	}
	if s.conn == nil {
		if err := s.dial(); err != nil {
			return err
		}
	}
	var out bytes.Buffer
	for _, e := range list {
		msg, err := s.format(e)
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "%d ", len(msg))
		out.Write(msg)
	}
	s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := s.conn.Write(out.Bytes())
	return err
}

func (s *Sender) dial() error {
	// Read every time, so that a renewed certificate needs no reload.
	settings, err := s.cfg.TLS()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	defer cancel()
	conn, err := (&tls.Dialer{Config: settings}).DialContext(ctx, "tcp", s.cfg.Address)
	if err != nil {
		return err
	}
	hungUp := make(chan struct{})
	s.conn, s.hungUp = conn, hungUp
	stop := context.AfterFunc(s.ctx, func() { conn.Close() })
	go func() {
		// The server never says anything, so this ends when the connection does.
		// With TLS 1.3 it is also how a refused client certificate shows.
		_, err := io.Copy(io.Discard, conn)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			s.log.Warn("the log server ended the connection", "error", err)
		}
		stop()
		conn.Close()
		close(hungUp)
	}()
	return nil
}

func (s *Sender) hangUp() {
	if s.conn != nil {
		s.conn.Close()
		<-s.hungUp
	}
	s.conn, s.hungUp = nil, nil
}

var severities = map[events.Severity]int{events.Warning: 4, events.Notice: 5, events.Info: 6}

func (s *Sender) format(e events.Event) ([]byte, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	// The format allows no more than microseconds.
	head := fmt.Sprintf("<%d>1 %s %s %s %d %s - ", facility*8+severities[e.Severity],
		e.Time.Format("2006-01-02T15:04:05.000000Z07:00"), s.host, headerField(s.cfg.AppName, 48), os.Getpid(), headerField(string(e.Type), 32))
	return append([]byte(head), data...), nil
}

// headerField makes s fit in the header, where a dash means that it is unknown.
func headerField(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	return s[:min(len(s), limit)]
}
