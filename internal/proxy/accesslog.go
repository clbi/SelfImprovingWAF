package proxy

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Access is a request and how it was answered.
type Access struct {
	Client    string // the address without the port
	Method    string
	Host      string
	Path      string // without the query string, but not masked
	UserAgent string
	// Status is 0 if the request ended without an answer.
	Status   int
	Bytes    int64
	Duration time.Duration
	// Aborted means that the answer was cut off.
	Aborted bool
}

// Observe calls done after each request.
func Observe(done func(Access), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// Copied first, because a handler further in may change the request.
		a := Access{Client: r.RemoteAddr, Method: r.Method, Host: r.Host, Path: r.URL.Path, UserAgent: r.UserAgent(), Aborted: true}
		if client, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			a.Client = client
		}
		rec := &recorder{ResponseWriter: w}
		defer func() {
			a.Status, a.Bytes, a.Duration = rec.status, rec.bytes, time.Since(start)
			if a.Status == 0 && !a.Aborted {
				a.Status = http.StatusOK
			}
			done(a)
		}()
		next.ServeHTTP(rec, r)
		a.Aborted = false
	})
}

// AccessLog logs one line for each request. The query string is left out,
// because it can hold passwords and other sensitive values. The path is logged as
// maskPath returns it.
func AccessLog(log *slog.Logger, maskPath func(string) string, next http.Handler) http.Handler {
	return Observe(func(a Access) {
		log.Info("request",
			"client", a.Client,
			"method", a.Method,
			"host", a.Host,
			"path", maskPath(a.Path),
			"status", a.Status,
			"bytes", a.Bytes,
			"duration_ms", float64(a.Duration.Microseconds())/1000,
			"aborted", a.Aborted,
		)
	}, next)
}

// recorder notes the status and size of a response.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(status int) {
	// 1xx answers come before the real one, except 101 which ends the exchange.
	if r.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Flush and Hijack are here because the core rules only pass on what the writer
// itself can do. Without them neither event streams nor WebSockets work.
func (r *recorder) Flush() { http.NewResponseController(r.ResponseWriter).Flush() }

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil && r.status == 0 {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

// Unwrap gives http.ResponseController the rest, such as deadlines.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
