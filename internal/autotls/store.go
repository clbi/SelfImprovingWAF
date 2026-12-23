package autotls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
)

// store keeps the account key and certificates of one authority on disk:
//
//	<root>/<authority>/account.pem
//	<root>/<authority>/certs/<domain>.pem   private key, then chain
//
// Authorities are kept apart so that switching from a test authority to a real
// one never serves test certificates. Key and chain share a file so that they
// are always replaced together.
type store struct {
	dir string
}

func newStore(root, directoryURL string) (*store, error) {
	u, err := url.Parse(directoryURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("DirectoryURL %q is not an https address", directoryURL)
	}
	sum := sha256.Sum256([]byte(directoryURL))
	s := &store{dir: filepath.Join(root, fmt.Sprintf("%s-%x", url.PathEscape(u.Hostname()), sum[:4]))}
	if err := os.MkdirAll(filepath.Join(s.dir, "certs"), 0o700); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	// Find out now, not after the authority has issued something.
	probe := filepath.Join(s.dir, "certs", ".probe")
	if err := writeFile(probe, nil); err != nil {
		return nil, fmt.Errorf("storage is not writable: %w", err)
	}
	return s, os.Remove(probe)
}

// accountKey returns the stored account key, creating it the first time.
func (s *store) accountKey() (crypto.Signer, error) {
	path := filepath.Join(s.dir, "account.pem")
	data, err := os.ReadFile(path)
	if err == nil {
		key, _, err := decode(data)
		if err != nil {
			return nil, fmt.Errorf("account key %s: %w", path, err)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if data, err = encode(key, nil); err != nil {
		return nil, err
	}
	return key, writeFile(path, data)
}

func (s *store) certPath(domain string) string {
	return filepath.Join(s.dir, "certs", domain+".pem")
}

func (s *store) saveCert(domain string, cert *tls.Certificate) error {
	data, err := encode(cert.PrivateKey, cert.Certificate)
	if err != nil {
		return err
	}
	return writeFile(s.certPath(domain), data)
}

// loadCert returns nil without an error if there is no certificate.
func (s *store) loadCert(domain string) (*tls.Certificate, error) {
	data, err := os.ReadFile(s.certPath(domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, chain, err := decode(data)
	if err != nil {
		return nil, err
	}
	cert, err := newCertificate(chain, key)
	if err != nil {
		return nil, err
	}
	return cert, cert.Leaf.VerifyHostname(domain)
}

// newCertificate checks that chain and key belong together.
func newCertificate(chain [][]byte, key crypto.Signer) (*tls.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if pub, ok := key.Public().(*ecdsa.PublicKey); !ok || !pub.Equal(leaf.PublicKey) {
		return nil, errors.New("certificate does not match its private key")
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

func encode(key crypto.PrivateKey, chain [][]byte) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: der}) // a Buffer never fails
	for _, c := range chain {
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c})
	}
	return buf.Bytes(), nil
}

func decode(data []byte) (key crypto.Signer, chain [][]byte, err error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			key, _ = k.(crypto.Signer)
		case "CERTIFICATE":
			chain = append(chain, block.Bytes)
		}
	}
	if key == nil {
		return nil, nil, errors.New("no private key in file")
	}
	return key, chain, nil
}

// writeFile replaces path atomically, readable by the owner only.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails harmlessly once renamed
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
