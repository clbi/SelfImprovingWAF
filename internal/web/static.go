package web

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

// StaticConfig describes a directory to serve.
type StaticConfig struct {
	Root string

	// Index lists the files to look for in a directory. The default is
	// index.html. Directories without one answer 404; they are never listed.
	Index []string

	// Fallback is a file inside Root to serve when nothing matches, such as
	// "index.html" for a single-page app.
	Fallback string

	// ShowHidden serves files and directories whose name starts with a dot.
	// Off by default because of files like .env and .git. The directory
	// .well-known is always served.
	ShowHidden bool

	// CacheControl is sent with every file when it is not empty.
	CacheControl string
}

// Static serves files from a directory. Symbolic links that lead out of the
// directory are not followed.
type Static struct {
	cfg  StaticConfig
	root *os.Root
}

// NewStatic opens the directory.
func NewStatic(cfg StaticConfig) (*Static, error) {
	if cfg.Root == "" {
		return nil, fmt.Errorf("web: static files need a root directory")
	}
	if len(cfg.Index) == 0 {
		cfg.Index = []string{"index.html"}
	}
	for _, name := range cfg.Index {
		if !fs.ValidPath(name) || name == "." {
			return nil, fmt.Errorf("web: invalid index file %q", name)
		}
	}
	cfg.Fallback = strings.TrimPrefix(cfg.Fallback, "/")
	if cfg.Fallback != "" && !fs.ValidPath(cfg.Fallback) {
		return nil, fmt.Errorf("web: invalid fallback file %q", cfg.Fallback)
	}
	if !validValue(cfg.CacheControl) {
		return nil, fmt.Errorf("web: invalid Cache-Control value")
	}
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return nil, fmt.Errorf("web: static files: %w", err)
	}
	return &Static{cfg: cfg, root: root}, nil
}

// Close releases the directory. Later requests answer 404.
func (s *Static) Close() error { return s.root.Close() }

func (s *Static) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "."
	}
	if s.visible(name) && s.serve(w, r, name) {
		return
	}
	if s.cfg.Fallback != "" && s.serveFile(w, r, s.cfg.Fallback) {
		return
	}
	http.NotFound(w, r)
}

func (s *Static) visible(name string) bool {
	if s.cfg.ShowHidden || name == "." {
		return true
	}
	for i, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") && !(i == 0 && part == ".well-known") {
			return false
		}
	}
	return true
}

func (s *Static) serve(w http.ResponseWriter, r *http.Request, name string) bool {
	info, err := s.root.Stat(name)
	if err != nil {
		return false
	}
	slash := strings.HasSuffix(r.URL.Path, "/")
	if !info.IsDir() {
		if slash && name != "." {
			return false // "/file.txt/" is not a file
		}
		return s.serveFile(w, r, name)
	}
	for _, index := range s.cfg.Index {
		file := path.Join(name, index)
		if info, err := s.root.Stat(file); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if !slash && name != "." {
			// Relative links in the page only work with the slash. The
			// redirect is relative, so it cannot lead to another host.
			target := "./" + url.PathEscape(path.Base(name)) + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusMovedPermanently)
			return true
		}
		return s.serveFile(w, r, file)
	}
	return false
}

func (s *Static) serveFile(w http.ResponseWriter, r *http.Request, name string) bool {
	// Check before opening: opening a named pipe would block.
	if info, err := s.root.Stat(name); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := s.root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	h := w.Header()
	h.Set("ETag", fmt.Sprintf(`"%x-%x"`, info.ModTime().UnixNano(), info.Size()))
	h.Set("X-Content-Type-Options", "nosniff")
	if s.cfg.CacheControl != "" {
		h.Set("Cache-Control", s.cfg.CacheControl)
	}
	http.ServeContent(w, r, name, info.ModTime(), f)
	return true
}
