package checks

import "testing"

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
)

func TestContainsHeaderToken(t *testing.T) {
	if !containsHeaderToken("from:to:subject", "from") {
		t.Fatal("from header not detected")
	}
	if containsHeaderToken("x-from:subject", "from") {
		t.Fatal("partial header token incorrectly matched")
	}
}

func TestDKIMKeyIssuesRejectsWeakRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	issues := dkimKeyIssues([]string{record})
	if len(issues) == 0 {
		t.Fatal("expected weak RSA key finding")
	}
}
