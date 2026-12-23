package web

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// CompressConfig controls gzip compression of responses.
type CompressConfig struct {
	Level   int // 1 (fastest) to 9 (smallest); zero means 5
	MinSize int // smaller responses are left alone; zero means 1024 bytes

	// Types lists the content types to compress. "text/*" matches a whole
	// group. The default covers text, JSON, JavaScript, XML, SVG and WASM.
	Types []string
}

var defaultTypes = []string{
	"text/*", "application/json", "application/javascript", "application/xml",
	"application/manifest+json", "application/ld+json", "application/problem+json",
	"application/rss+xml", "application/atom+xml", "application/xhtml+xml",
	"application/wasm", "image/svg+xml", "font/ttf", "font/otf",
}

// Compress compresses responses for clients that accept gzip.
type Compress struct {
	minSize int
	types   []string
	writers sync.Pool
}

// NewCompress validates the configuration.
func NewCompress(cfg CompressConfig) (*Compress, error) {
	if cfg.Level == 0 {
		cfg.Level = 5
	}
	if cfg.Level < gzip.BestSpeed || cfg.Level > gzip.BestCompression {
		return nil, fmt.Errorf("web: compression level %d is not between 1 and 9", cfg.Level)
	}
	if cfg.MinSize < 0 {
		return nil, fmt.Errorf("web: the smallest size to compress cannot be negative")
	}
	if cfg.MinSize == 0 {
		cfg.MinSize = 1024
	}
	if len(cfg.Types) == 0 {
		cfg.Types = defaultTypes
	}
	c := &Compress{minSize: cfg.MinSize}
	for _, t := range cfg.Types {
		c.types = append(c.types, strings.ToLower(t))
	}
	c.writers.New = func() any {
		gz, _ := gzip.NewWriterLevel(io.Discard, cfg.Level) // the level is valid
		return gz
	}
	return c, nil
}

// Wrap compresses the responses of next when it is worthwhile.
func (c *Compress) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := &compressWriter{
			ResponseWriter: w, c: c,
			// A HEAD response has no body to measure or compress.
			accepted: r.Method != http.MethodHead && acceptsGzip(r.Header.Values("Accept-Encoding")),
		}
		next.ServeHTTP(cw, r)
		// Not deferred: after a panic the response must look cut off.
		cw.finish()
	})
}

// acceptsGzip follows RFC 9110: q=0 means no, and * covers unnamed encodings.
func acceptsGzip(values []string) bool {
	star := false
	for _, part := range strings.Split(strings.Join(values, ","), ",") {
		name, params, _ := strings.Cut(part, ";")
		ok := true
		for _, p := range strings.Split(params, ";") {
			key, value, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(key), "q") {
				q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				ok = err == nil && q > 0
			}
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip", "x-gzip":
			return ok
		case "*":
			star = ok
		}
	}
	return star
}

func (c *Compress) matches(contentType string) bool {
	t, _, _ := strings.Cut(contentType, ";")
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "text/event-stream" {
		return false // events must arrive one by one
	}
	for _, want := range c.types {
		if group, ok := strings.CutSuffix(want, "/*"); ok {
			if strings.HasPrefix(t, group+"/") {
				return true
			}
		} else if t == want {
			return true
		}
	}
	return false
}

// compressWriter holds back the start of the response until it is known whether
// it is worth compressing.
type compressWriter struct {
	http.ResponseWriter
	c        *Compress
	accepted bool

	status  int // zero until the app has answered
	decided bool
	buf     []byte
	gz      *gzip.Writer // set when compressing
}

func (w *compressWriter) WriteHeader(status int) {
	if w.status != 0 || w.decided {
		return
	}
	if status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status = status
	if !w.eligible() {
		w.decide(false)
	} else if n, err := strconv.Atoi(w.Header().Get("Content-Length")); err == nil && n < w.c.minSize {
		w.decide(false)
	}
}

// eligible looks at everything except the size.
func (w *compressWriter) eligible() bool {
	h := w.Header()
	if w.status < 200 || w.status == http.StatusNoContent || w.status == http.StatusNotModified ||
		w.status == http.StatusPartialContent || h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" {
		return false
	}
	if t := h.Get("Content-Type"); t != "" && !w.c.matches(t) {
		return false
	}
	for _, v := range h.Values("Cache-Control") {
		if strings.Contains(strings.ToLower(v), "no-transform") {
			return false
		}
	}
	// Caches must know that the answer depends on Accept-Encoding, also when
	// this particular client gets it uncompressed.
	addVary(h)
	return w.accepted
}

func addVary(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name == "*" || strings.EqualFold(name, "Accept-Encoding") {
				return
			}
		}
	}
	h.Add("Vary", "Accept-Encoding")
}

// decide sends the headers and whatever has been held back.
func (w *compressWriter) decide(compress bool) error {
	w.decided = true
	h := w.Header()
	if compress && h.Get("Content-Type") == "" {
		t := http.DetectContentType(w.buf)
		h.Set("Content-Type", t)
		compress = w.c.matches(t)
	}
	if compress {
		h.Set("Content-Encoding", "gzip")
		h.Del("Content-Length")
		h.Del("Accept-Ranges")
		// The bytes differ from the original, so a strong ETag would lie.
		if tag := h.Get("ETag"); tag != "" && !strings.HasPrefix(tag, "W/") {
			h.Set("ETag", "W/"+tag)
		}
		w.gz = w.c.writers.Get().(*gzip.Writer)
		w.gz.Reset(w.ResponseWriter)
	}
	w.ResponseWriter.WriteHeader(w.status)
	buf := w.buf
	w.buf = nil
	if len(buf) == 0 {
		return nil
	}
	_, err := w.write(buf)
	return err
}

func (w *compressWriter) write(p []byte) (int, error) {
	if w.gz != nil {
		return w.gz.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *compressWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.decided {
		return w.write(p)
	}
	w.buf = append(w.buf, p...)
	if len(w.buf) >= w.c.minSize {
		if err := w.decide(true); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// ReadFrom lets uncompressed files be sent without copying them through memory.
func (w *compressWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.decided && w.gz == nil {
		return io.Copy(w.ResponseWriter, r)
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}

func (w *compressWriter) finish() {
	if w.status == 0 {
		return // the server sends an empty 200
	}
	if !w.decided {
		w.decide(false) // it ended before reaching the smallest size
	}
	if w.gz != nil {
		w.gz.Close()
		w.gz.Reset(io.Discard)
		w.c.writers.Put(w.gz)
		w.gz = nil
	}
}

// FlushError sends what there is. A response that is flushed early is a stream
// of unknown length, so it is compressed even if little has been written.
func (w *compressWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if !w.decided {
		if len(w.buf) == 0 && w.Header().Get("Content-Type") == "" {
			// Nothing to tell the type from.
			w.decide(false)
		} else if err := w.decide(true); err != nil {
			return err
		}
	}
	if w.gz != nil {
		if err := w.gz.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *compressWriter) Flush() { w.FlushError() }

func (w *compressWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *compressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
