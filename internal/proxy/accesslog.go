package proxy

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// AccessLog logs one line for each request. The query string is left out,
// because it can hold passwords and other sensitive values. The path is logged as
// maskPath returns it.
func AccessLog(log *slog.Logger, maskPath func(string) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// Copied first, because a handler further in may change the request.
		method, host, path := r.Method, r.Host, r.URL.Path
		rec := &recorder{ResponseWriter: w}
		completed := false
		defer func() {
			client, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				client = r.RemoteAddr
			}
			status := rec.status
			if status == 0 && completed {
				status = http.StatusOK
			}
			log.Info("request",
				"client", client,
				"method", method,
				"host", host,
				"path", maskPath(path),
				"status", status,
				"bytes", rec.bytes,
				"duration_ms", float64(time.Since(start).Microseconds())/1000,
				"aborted", !completed,
			)
		}()
		next.ServeHTTP(rec, r)
		completed = true
	})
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
