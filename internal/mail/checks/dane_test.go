package checks

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestTLSAMatchesLeafCertificateHash(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Raw: der, PublicKey: &key.PublicKey}
	sum := sha256.Sum256(der)
	rec := &mdns.TLSA{Usage: 3, Selector: 0, MatchingType: 1, Certificate: hex.EncodeToString(sum[:])}
	if !tlsaMatches(rec, tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}) {
		t.Fatal("TLSA leaf hash should match")
	}
}

func TestTLSAIgnoresUnsupportedUsage(t *testing.T) {
	rec := &mdns.TLSA{Usage: 0, Selector: 0, MatchingType: 0, Certificate: "00"}
	if tlsaMatches(rec, tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte{0}}}}) {
		t.Fatal("PKIX usage is not treated as a DANE match")
	}
}
