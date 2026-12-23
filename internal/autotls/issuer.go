package autotls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// issuer obtains certificates from an ACME authority.
type issuer struct {
	log        *slog.Logger
	store      *store
	challenges *challenges
	directory  string
	email      string
	http       *http.Client

	mu     sync.Mutex
	client *acme.Client // registered client; nil until first use and after errors
}

func newIssuer(cfg Config, st *store, ch *challenges) (*issuer, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", cfg.CAFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	return &issuer{
		log:        cfg.Logger,
		store:      st,
		challenges: ch,
		directory:  cfg.DirectoryURL,
		email:      cfg.Email,
		http:       &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}, nil
}

func (i *issuer) issue(ctx context.Context, domain string, attempt int) (cert *tls.Certificate, err error) {
	client, err := i.registered(ctx)
	if err != nil {
		return nil, fmt.Errorf("register account: %w", err)
	}
	defer func() {
		if err != nil {
			// The authority may have forgotten the account, so register again
			// next time. For a known key that only looks the account up.
			i.mu.Lock()
			if i.client == client {
				i.client = nil
			}
			i.mu.Unlock()
		}
	}()

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return nil, fmt.Errorf("create order: %w", err)
	}
	for _, url := range order.AuthzURLs {
		if err := i.authorize(ctx, client, url, domain, attempt); err != nil {
			return nil, err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("wait for order: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("finalize order: %w", err)
	}
	return newCertificate(chain, key)
}

// registered returns a client whose account exists at the authority.
func (i *issuer) registered(ctx context.Context) (*acme.Client, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.client != nil {
		return i.client, nil
	}
	key, err := i.store.accountKey()
	if err != nil {
		return nil, err
	}
	client := &acme.Client{
		Key:          key,
		DirectoryURL: i.directory,
		HTTPClient:   i.http,
		UserAgent:    "SelfImprovingWAF",
		RetryBackoff: requestBackoff,
	}
	account := &acme.Account{}
	if i.email != "" {
		account.Contact = []string{"mailto:" + i.email}
	}
	_, err = client.Register(ctx, account, func(terms string) bool {
		i.log.Info("accepting the certificate authority's terms of service", "terms", terms)
		return true
	})
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	i.client = client
	return client, nil
}

// authorize proves control of domain, unless the authority remembers an earlier
// proof. A failed challenge spoils the whole order, so only one kind is tried
// per attempt, alternating between attempts.
func (i *issuer) authorize(ctx context.Context, client *acme.Client, url, domain string, attempt int) error {
	authz, err := client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("get authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}

	kinds := []string{"http-01", "tls-alpn-01"}
	if attempt%2 == 1 {
		slices.Reverse(kinds)
	}
	var chal *acme.Challenge
	for _, kind := range kinds {
		if n := slices.IndexFunc(authz.Challenges, func(c *acme.Challenge) bool { return c.Type == kind }); n >= 0 {
			chal = authz.Challenges[n]
			break
		}
	}
	if chal == nil {
		return errors.New("the authority offers neither http-01 nor tls-alpn-01")
	}

	switch chal.Type {
	case "http-01":
		response, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		defer i.challenges.addResponse(chal.Token, response)()
	case "tls-alpn-01":
		cert, err := client.TLSALPN01ChallengeCert(chal.Token, domain)
		if err != nil {
			return err
		}
		defer i.challenges.addCert(domain, &cert)()
	}
	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("accept %s challenge: %w", chal.Type, err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("%s challenge: %w", chal.Type, err)
	}
	return nil
}

// requestBackoff retries single requests a few times, quickly. Longer waits,
// such as for a rate limit, are left to the manager so that they do not hold up
// other domains.
func requestBackoff(n int, _ *http.Request, resp *http.Response) time.Duration {
	if n > 5 || resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		return 0
	}
	return min(time.Duration(n)*time.Second, 5*time.Second)
}

// retryAfter reports how long a rate limiting authority asked us to wait.
func retryAfter(err error) (time.Duration, bool) {
	var ae *acme.Error
	if !errors.As(err, &ae) {
		return 0, false
	}
	return acme.RateLimit(ae)
}

// challenges holds the answers to the authority's pending challenges.
type challenges struct {
	mu        sync.RWMutex
	responses map[string]string           // http-01, by token
	certs     map[string]*tls.Certificate // tls-alpn-01, by domain
}

func (c *challenges) response(token string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.responses[token]
}

func (c *challenges) cert(domain string) *tls.Certificate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.certs[domain]
}

// addResponse and addCert return a function that removes the answer again.

func (c *challenges) addResponse(token, response string) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.responses == nil {
		c.responses = map[string]string{}
	}
	c.responses[token] = response
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.responses, token)
	}
}

func (c *challenges) addCert(domain string, cert *tls.Certificate) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.certs == nil {
		c.certs = map[string]*tls.Certificate{}
	}
	c.certs[domain] = cert
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.certs, domain)
	}
}
