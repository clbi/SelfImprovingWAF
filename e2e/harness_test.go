//go:build e2e

// Package e2e tests the WAF's container in front of a real app. Everything runs
// on this machine. See README.md.
package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	var stderr bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// container starts a container and removes it after the test.
func container(t *testing.T, args ...string) string {
	t.Helper()
	id := docker(t, append([]string{"run", "--detach"}, args...)...)
	t.Cleanup(func() { exec.Command("docker", "rm", "--force", "--volumes", id).Run() })
	return id
}

// freeAddress returns a loopback address that nothing listens on.
func freeAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// eventually waits until check returns nil.
func eventually(t *testing.T, limit time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("still failing after %v: %v", limit, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// backend is the protected app, which keeps its address when it is updated.
type backend struct {
	t       *testing.T // the whole test, which the containers live as long as
	address string
	id      string
}

func startApp(t *testing.T) *backend {
	t.Helper()
	b := &backend{t: t, address: freeAddress(t)}
	b.run(t, target.Image)
	return b
}

// update replaces the app with its newer version.
func (b *backend) update(t *testing.T) {
	t.Helper()
	docker(t, "rm", "--force", "--volumes", b.id)
	b.run(t, target.Update)
}

func (b *backend) run(t *testing.T, image string) {
	t.Helper()
	id := container(b.t, "--publish", fmt.Sprintf("%s:%d", b.address, target.Port), image)
	b.id = id
	b.t.Cleanup(func() {
		if b.t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "30", id).CombinedOutput()
			b.t.Logf("log of the app:\n%s", out)
		}
	})
	eventually(t, time.Minute, func() error {
		res, err := http.Get("http://" + b.address + target.Ready)
		if err != nil {
			return err
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("the app answers %s", res.Status)
		}
		return nil
	})
}

// waf is the running WAF. It shares the network of this machine, so that
// visitors can have different loopback addresses.
type waf struct {
	id     string
	domain string // the app's public name, which is never looked up
	http   string // address for visitors
	https  string // the same, with TLS
	admin  string // address of the admin API
	// roots makes visitors use HTTPS, and is what they trust.
	roots *x509.CertPool
}

// settings are what a test adds to the WAF's configuration.
type settings struct {
	Domain string // app.test when empty
	HTTP   string // address for plain HTTP, any free one when empty
	Global string // YAML at the top level
	App    string // YAML for the app, on one or more lines without indentation
	// Files are put next to the configuration, in /etc/waf.
	Files map[string][]byte
}

// startWAF runs the WAF with times that are much shorter than normal, so that
// the test does not have to wait for days.
func startWAF(t *testing.T, upstream string, s settings) *waf {
	t.Helper()
	w := &waf{
		domain: cmp.Or(s.Domain, "app.test"),
		http:   cmp.Or(s.HTTP, freeAddress(t)), https: freeAddress(t), admin: freeAddress(t),
	}
	config := fmt.Sprintf(`
listen: {http: "%s", https: "%s"}
admin: {listen: "%s"}
rule_interval: 200ms
%s
apps:
  - name: app
    domains: ["%s"]
    upstreams: ["http://%s"]
    scan: {check_interval: 2s, request_interval: 5ms, confirm_delay: 500ms}
    learning: {min_sources: 3, min_requests: 5}
    %s
`, w.http, w.https, w.admin, s.Global, w.domain, upstream, strings.ReplaceAll(s.App, "\n", "\n    "))

	// The WAF runs as another user in its container.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"waf.yaml": []byte(config)}
	maps.Copy(files, s.Files)
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w.id = container(t, "--network", "host", "--volume", dir+":/etc/waf:ro",
		cmp.Or(os.Getenv("WAF_IMAGE"), "waf"))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("log of the WAF:\n%s", w.log(t))
		}
	})
	w.waitUntilReady(t)
	return w
}

func (w *waf) waitUntilReady(t *testing.T) {
	t.Helper()
	eventually(t, 20*time.Second, func() error {
		_, err := w.call(http.MethodGet, "/v1/status", nil, nil)
		return err
	})
}

// restart stops the WAF with the given signal and starts it again, with the
// data it has stored.
func (w *waf) restart(t *testing.T, signal string) {
	t.Helper()
	docker(t, "kill", "--signal", signal, w.id)
	docker(t, "wait", w.id)
	docker(t, "start", w.id)
	w.waitUntilReady(t)
}

func (w *waf) log(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("docker", "logs", w.id).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// logged returns the log entries with the given message.
func (w *waf) logged(t *testing.T, message string) []object {
	t.Helper()
	var found []object
	for line := range strings.Lines(w.log(t)) {
		var entry object
		if json.Unmarshal([]byte(line), &entry) == nil && entry["msg"] == message {
			found = append(found, entry)
		}
	}
	return found
}

// call uses the admin API. The answer is decoded into result unless it is nil.
func (w *waf) call(method, path string, body, result any) (int, error) {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://"+w.admin+path, payload)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, err
	}
	if res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("%s %s: %s: %s", method, path, res.Status, data)
	}
	if result != nil {
		return res.StatusCode, json.Unmarshal(data, result)
	}
	return res.StatusCode, nil
}

// visitor is someone who uses the app through the WAF.
type visitor struct {
	client *http.Client
	base   string
	token  string // sent as a bearer token when set
	// forwardedFor is sent as X-Forwarded-For when set.
	forwardedFor string
	serial       int64 // different for every visitor in a test run
}

var visitors atomic.Int64

// visitor returns a new visitor with the address 127.0.1.n. The WAF counts each
// loopback address as a source of its own.
func (w *waf) visitor(n int) *visitor {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(n))}}
	scheme, address := "http://", w.http
	if w.roots != nil {
		scheme, address = "https://", w.https
	}
	return &visitor{
		base:   scheme + w.domain,
		serial: visitors.Add(1),
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: w.roots},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp", address)
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// do sends a request and returns the status and body of the answer.
func (v *visitor) do(t *testing.T, method, path, contentType string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, v.base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "sv-SE,sv;q=0.8,en;q=0.5")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if v.token != "" {
		req.Header.Set("Authorization", "Bearer "+v.token)
		req.Header.Set("Cookie", "language=sv_SE; token="+v.token)
	}
	if v.forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", v.forwardedFor)
	}
	res, err := v.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return res.StatusCode, answer
}

func (v *visitor) expect(t *testing.T, method, path string, want int, contentType string, body []byte) object {
	t.Helper()
	status, answer := v.do(t, method, path, contentType, body)
	if status != want {
		t.Errorf("%s %s: got status %d, want %d\nsent: %.300s\nanswer: %.300s", method, path, status, want, body, answer)
	}
	var o object
	json.Unmarshal(answer, &o) // not every answer is a JSON object
	return o
}

func (v *visitor) get(t *testing.T, path string) object {
	t.Helper()
	return v.expect(t, http.MethodGet, path, http.StatusOK, "", nil)
}

func (v *visitor) send(t *testing.T, method, path string, want int, body object) object {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return v.expect(t, method, path, want, "application/json", data)
}

func (v *visitor) upload(t *testing.T, path string, want int, name, contentType string, file []byte) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {fmt.Sprintf(`form-data; name="file"; filename="%s"`, name)},
		"Content-Type":        {contentType},
	})
	if err != nil {
		t.Fatal(err)
	}
	part.Write(file)
	form.Close()
	v.expect(t, http.MethodPost, path, want, form.FormDataContentType(), body.Bytes())
}

func escape(s string) string { return url.QueryEscape(s) }

// object is a JSON object. Missing values read as zero, since the failed
// request has already been reported.
type object map[string]any

func (o object) value(keys ...string) any {
	var v any = map[string]any(o)
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func (o object) text(keys ...string) string {
	s, _ := o.value(keys...).(string)
	return s
}

func (o object) number(keys ...string) int {
	f, _ := o.value(keys...).(float64)
	return int(f)
}
