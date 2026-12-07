package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// certAuthority is relay's own CA: a certificate plus the private key that
// signs leaf certificates. The key lives only in memory and is never written.
type certAuthority struct {
	cert *x509.Certificate // parsed form, used as the "parent" when signing
	der  []byte            // raw bytes, sent to clients after each leaf
	key  *ecdsa.PrivateKey

	// Leaf cache: one certificate per hostname. Connections are handled in
	// parallel goroutines, so the map is guarded by a mutex.
	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// newCA makes a fresh, self-signed CA valid for 24 hours.
func newCA() (*certAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("CA key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay lab CA"},
		NotBefore:             time.Now().Add(-time.Minute), // slack for clock skew
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true, // without this, IsCA is ignored
	}

	// tmpl twice = the certificate is its own parent: self-signed.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return &certAuthority{cert: cert, der: der, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

// writePEM saves only the public certificate, for clients to trust.
func (ca *certAuthority) writePEM(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
}

// leafFor returns a certificate for one hostname, signed by this CA.
// It makes the certificate on first use and reuses it after that.
func (ca *certAuthority) leafFor(name string) (*tls.Certificate, error) {
	if name == "" {
		return nil, fmt.Errorf("client sent no hostname (SNI)")
	}

	ca.mu.Lock() // one goroutine at a time past this point
	defer ca.mu.Unlock()

	if leaf, ok := ca.leaves[name]; ok {
		return leaf, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64)) // random 64-bit number
	if err != nil {
		return nil, fmt.Errorf("leaf serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,                  // may prove identity in a handshake
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, // may act as a TLS server
	}
	// Clients check the name against these lists, never against CommonName.
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}

	// Parent is the CA (ca.cert, ca.key): this is what "signed by my CA" means.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("leaf certificate: %w", err)
	}

	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.der}, // the chain: leaf first, then the CA
		PrivateKey:  key,
	}
	ca.leaves[name] = leaf
	return leaf, nil
}
