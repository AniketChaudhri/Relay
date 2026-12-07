package main

import (
	"crypto/x509"
	"testing"
)

// A client that trusts only our CA must accept the leaf for "localhost"
// and reject it for any other name.
func TestLeafVerifiesAgainstCA(t *testing.T) {
	ca, err := newCA()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.leafFor("localhost")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert) // what --cacert ca.pem does in curl

	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost"}); err != nil {
		t.Errorf("leaf should verify for localhost: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com"}); err == nil {
		t.Error("leaf must not verify for a different name")
	}

	again, _ := ca.leafFor("localhost")
	if again != leaf {
		t.Error("second call should return the cached leaf")
	}
}
