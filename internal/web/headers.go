package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
)

// HeadersConfig changes headers on the way to the app and back.
type HeadersConfig struct {
	Request  HeaderChanges
	Response HeaderChanges
}

// HeaderChanges are applied in the order Remove, Set, Add.
type HeaderChanges struct {
	Remove []string
	Set    map[string]string // replaces any existing value
	Add    map[string]string // keeps existing values
}

// Headers applies a HeadersConfig.
type Headers struct{ request, response HeaderChanges }

// Changing these would break the connection itself.
var protected = map[string]bool{
	"Connection": true, "Content-Length": true, "Host": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// NewHeaders validates the changes.
func NewHeaders(cfg HeadersConfig) (*Headers, error) {
	request, err := cfg.Request.normalize()
	if err != nil {
		return nil, fmt.Errorf("web: request headers: %w", err)
	}
	response, err := cfg.Response.normalize()
	if err != nil {
		return nil, fmt.Errorf("web: response headers: %w", err)
	}
	return &Headers{request, response}, nil
}

func (c HeaderChanges) normalize() (HeaderChanges, error) {
	var out HeaderChanges
	for _, name := range c.Remove {
		key, err := headerName(name)
		if err != nil {
			return out, err
		}
		out.Remove = append(out.Remove, key)
	}
	var err error
	if out.Set, err = normalizeMap(c.Set); err != nil {
		return out, err
	}
	out.Add, err = normalizeMap(c.Add)
	return out, err
}

func normalizeMap(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for name, value := range in {
		key, err := headerName(name)
		if err != nil {
			return nil, err
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%q is listed twice", key)
		}
		if !validValue(value) {
			return nil, fmt.Errorf("%q has an invalid value", key)
		}
		out[key] = value
	}
	return out, nil
}

func headerName(name string) (string, error) {
	const symbols = "!#$%&'*+-.^_`|~"
	for _, c := range name {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune(symbols, c)) {
			return "", fmt.Errorf("%q is not a header name", name)
		}
	}
	key := textproto.CanonicalMIMEHeaderKey(name)
	if key == "" {
		return "", fmt.Errorf("a header name is empty")
	}
	if protected[key] {
		return "", fmt.Errorf("%q cannot be changed", key)
	}
	return key, nil
}

// validValue rejects control characters, above all line breaks.
func validValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if (v[i] < ' ' && v[i] != '\t') || v[i] == 0x7f {
			return false
		}
	}
	return true
}

func (c HeaderChanges) empty() bool { return len(c.Remove)+len(c.Set)+len(c.Add) == 0 }

func (c HeaderChanges) apply(h http.Header) {
	for _, key := range c.Remove {
		delete(h, key)
	}
	for key, value := range c.Set {
		h[key] = []string{value}
	}
	for key, value := range c.Add {
		h.Add(key, value)
	}
}

// Wrap changes the headers of every request to next and of its response.
func (hs *Headers) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hs.request.empty() {
			r2 := *r
			r2.Header = r.Header.Clone()
			for name := range r2.Header {
				// Some apps cannot tell X_Name from X-Name, so a visitor could
				// otherwise add to a header that is set here.
				if key := textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(name, "_", "-")); key != name && hs.request.Set[key] != "" {
					delete(r2.Header, name)
				}
			}
			hs.request.apply(r2.Header)
			r = &r2
		}
		if hs.response.empty() {
			next.ServeHTTP(w, r)
			return
		}
		hw := &headerWriter{ResponseWriter: w, changes: hs.response}
		next.ServeHTTP(hw, r)
		hw.finish()
	})
}

// headerWriter waits until the app has set its headers, so that the
// configured changes win.
type headerWriter struct {
	http.ResponseWriter
	changes HeaderChanges
	applied bool
}

func (w *headerWriter) finish() {
	if !w.applied {
		w.applied = true
		w.changes.apply(w.Header())
	}
}

func (w *headerWriter) WriteHeader(status int) {
	// Informational responses come before the real headers.
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.finish()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *headerWriter) Write(p []byte) (int, error) {
	w.finish()
	return w.ResponseWriter.Write(p)
}

func (w *headerWriter) ReadFrom(r io.Reader) (int64, error) {
	w.finish()
	return io.Copy(w.ResponseWriter, r)
}

func (w *headerWriter) FlushError() error {
	w.finish()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *headerWriter) Flush() { w.FlushError() }

func (w *headerWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *headerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
