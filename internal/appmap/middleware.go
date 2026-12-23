package appmap

import (
	"io"
	"net/http"
	"time"
)

// Middleware learns from the requests that pass through to next. Place it
// closest to the app, inside everything that blocks, so that blocked requests
// are never learned from. The address in RemoteAddr is taken to be the visitor.
func (l *Learner) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		req := ReadRequest(r, l.cfg.MaxBody)
		creds := credentials(r)
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, WithRequest(r, req))
		l.observe(r, req, creds, rec, start)
	})
}

// recorder notes the status of the response.
type recorder struct {
	http.ResponseWriter
	code int
}

func (w *recorder) status() int {
	if w.code == 0 {
		return http.StatusOK
	}
	return w.code
}

func (w *recorder) WriteHeader(code int) {
	// Other 1xx codes are followed by the real one.
	if w.code == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *recorder) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// ReadFrom keeps the fast path for files.
func (w *recorder) ReadFrom(r io.Reader) (int64, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return io.Copy(w.ResponseWriter, r)
}

func (w *recorder) Flush() { http.NewResponseController(w.ResponseWriter).Flush() }

// Unwrap gives http.ResponseController the rest, such as Hijack.
func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }
