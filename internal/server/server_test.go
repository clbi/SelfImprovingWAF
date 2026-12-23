package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

func configFor(t *testing.T, addr, upstream string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(fmt.Appendf(nil,
		"listen: {http: '%s'}\napps:\n  - {name: a, domains: [a.test], upstreams: ['%s']}\n", addr, upstream))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func app(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func says(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, s) }
}

// freeAddr returns an address that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func start(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	s := New(io.Discard)
	if err := s.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	return s
}

func get(client *http.Client, addr string) (string, error) {
	req, err := http.NewRequest("GET", "http://"+addr+"/", nil)
	if err != nil {
		return "", err
	}
	req.Host = "a.test"
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return string(body), err
}

func TestReloadUnderLoadLosesNoRequests(t *testing.T) {
	one, two := app(t, says("one")), app(t, says("two"))
	addr := freeAddr(t)
	s := start(t, configFor(t, addr, one))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			client := &http.Client{Transport: &http.Transport{}}
			defer client.CloseIdleConnections()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if body, err := get(client, addr); err != nil || body != "one" && body != "two" {
					t.Errorf("got %q, %v during reloads", body, err)
					return
				}
			}
		})
	}
	for i := range 50 {
		if err := s.Apply(configFor(t, addr, []string{one, two}[i%2])); err != nil {
			t.Error(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
}

func TestRequestInProgressSurvivesReloadToAnotherAddress(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slow := app(t, func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		io.WriteString(w, "slow")
	})
	oldAddr, newAddr := freeAddr(t), freeAddr(t)
	s := start(t, configFor(t, oldAddr, slow))

	result := make(chan string, 1)
	go func() {
		body, err := get(&http.Client{Transport: &http.Transport{}}, oldAddr)
		result <- fmt.Sprint(body, err)
	}()
	<-started
	if err := s.Apply(configFor(t, newAddr, app(t, says("new")))); err != nil {
		t.Fatal(err)
	}
	if body, err := get(http.DefaultClient, newAddr); err != nil || body != "new" {
		t.Errorf("the new address gave %q, %v", body, err)
	}
	close(release)
	if got := <-result; got != "slow<nil>" {
		t.Errorf("the request in progress got %q", got)
	}
}

func TestFailedApplyKeepsServing(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	addr := freeAddr(t)
	s := start(t, configFor(t, addr, app(t, says("one"))))
	if err := s.Apply(configFor(t, busy.Addr().String(), app(t, says("two")))); err == nil {
		t.Fatal("Apply succeeded on an address in use")
	}
	if body, err := get(http.DefaultClient, addr); err != nil || body != "one" {
		t.Errorf("got %q, %v after a failed Apply", body, err)
	}
}
