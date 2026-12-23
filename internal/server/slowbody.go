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
