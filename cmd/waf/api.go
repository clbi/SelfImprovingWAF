package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/config"
)

// callAPI calls the admin API of a running WAF. The container has no other
// client. The address and the token come from the configuration file.
func callAPI(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("waf api", flag.ContinueOnError)
	path := flags.String("config", defaultConfig, "path of the configuration file")
	method := flags.String("X", "", "HTTP method (default GET, or POST with a body)")
	data := flags.String("d", "", "request body, or @- to read it from standard input")
	showHeaders := flags.Bool("i", false, "show the headers of the answer")
	headers := http.Header{}
	flags.Func("H", "extra header, as 'Name: value' (can be repeated)", func(s string) error {
		name, value, ok := strings.Cut(s, ":")
		if !ok {
			return errors.New("must look like 'Name: value'")
		}
		headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		return nil
	})
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: waf api [flags] PATH, such as /v1/status")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 1 || !strings.HasPrefix(flags.Arg(0), "/") {
		return errors.New("give one path, such as /v1/status, after the flags")
	}

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if !cfg.Admin.IsEnabled() {
		return errors.New("the admin API is turned off in the configuration")
	}
	api, err := cfg.Admin.APIConfig()
	if err != nil {
		return err
	}

	var body io.Reader
	switch *data {
	case "":
	case "@-":
		body = stdin
	default:
		body = strings.NewReader(*data)
	}
	if *method == "" {
		*method = http.MethodGet
		if body != nil {
			*method = http.MethodPost
		}
	}
	transport, scheme := &http.Transport{}, "http://"
	if cfg.Admin.TLS != nil {
		scheme = "https://"
		if transport.TLSClientConfig, err = trustOnly(cfg.Admin.TLS); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(*method, scheme+localAddress(api.Listen)+flags.Arg(0), body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if req.URL.Path == "/v1/config" {
		req.Header.Set("Content-Type", "application/yaml")
	}
	if token := bestToken(api); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for name, values := range headers {
		req.Header[name] = values
	}

	// The token must not leave the machine through a proxy from the environment.
	client := &http.Client{Transport: transport, Timeout: time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if *showHeaders {
		fmt.Fprintln(stdout, resp.Proto, resp.Status)
		resp.Header.Write(stdout)
		fmt.Fprintln(stdout)
	}
	if _, err := io.Copy(stdout, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("the answer was %s", resp.Status)
	}
	return nil
}

// bestToken returns the token with the most access, or "" if none is needed.
func bestToken(api adminapi.Config) string {
	if api.Token != "" {
		return api.Token
	}
	for _, level := range []adminapi.Access{adminapi.AccessFull, adminapi.AccessOperate, adminapi.AccessRead} {
		for _, c := range api.Clients {
			if c.Access == level {
				return c.Token
			}
		}
	}
	return ""
}

// trustOnly accepts exactly the configured certificate. It is usually not made
// out to localhost, and can be self-signed.
func trustOnly(settings *config.AdminTLS) (*tls.Config, error) {
	cert, err := settings.Certificate()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		InsecureSkipVerify: true, // replaced by VerifyConnection
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, cert.Certificate[0]) {
				return errors.New("the certificate is not the one in the configuration; reload the WAF if the file was replaced")
			}
			return nil
		},
	}, nil
}

// localAddress turns an address that listens on every interface into one that
// can be called.
func localAddress(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}
