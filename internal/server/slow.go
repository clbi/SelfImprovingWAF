package server

import (
	"io"
	"net/http"
	"time"
)

// A request body gets bodyGrace, plus the time it takes at bodyRate. Without a
// limit, a few slow visitors could keep every connection and buffer busy.
var bodyGrace = 30 * time.Second

const bodyRate = 1 << 10 // bytes per second

// limitSlowBody cuts off a visitor who sends the body too slowly.
func limitSlowBody(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &pacedBody{ReadCloser: r.Body, conn: http.NewResponseController(w)}
	}
}

type pacedBody struct {
	io.ReadCloser
	conn  *http.ResponseController
	start time.Time
	bytes int64
}

func (b *pacedBody) Read(p []byte) (int, error) {
	if b.start.IsZero() {
		b.start = time.Now()
	}
	// Writers without deadlines are only seen in tests.
	_ = b.conn.SetReadDeadline(b.start.Add(bodyGrace + time.Duration(b.bytes/bodyRate)*time.Second))
	n, err := b.ReadCloser.Read(p)
	b.bytes += int64(n)
	if err == io.EOF {
		// The app may take its time to answer.
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return n, err
}

// writeGrace is how long a visitor may take to receive one piece of an answer,
// which is at most 32 kB when it comes from an app.
var writeGrace = 2 * time.Minute

// pacedWriter cuts off a visitor who stops reading the answer. Time when the
// app has nothing to send does not count, so event streams can stay open.
type pacedWriter struct {
	http.ResponseWriter
	conn *http.ResponseController
}

func newPacedWriter(w http.ResponseWriter) *pacedWriter {
	p := &pacedWriter{w, http.NewResponseController(w)}
	p.stop() // the previous request on the connection may have left a deadline
	return p
}

// Writers without deadlines are only seen in tests.
func (w *pacedWriter) start() { _ = w.conn.SetWriteDeadline(time.Now().Add(writeGrace)) }
func (w *pacedWriter) stop()  { _ = w.conn.SetWriteDeadline(time.Time{}) }

func (w *pacedWriter) Write(b []byte) (int, error) {
	w.start()
	defer w.stop()
	return w.ResponseWriter.Write(b)
}

// FlushError is what http.ResponseController looks for.
func (w *pacedWriter) FlushError() error {
	w.start()
	defer w.stop()
	return w.conn.Flush()
}

// finish covers what the server sends after the handler has returned.
func (w *pacedWriter) finish() { w.start() }

// Unwrap gives http.ResponseController the rest.
func (w *pacedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
