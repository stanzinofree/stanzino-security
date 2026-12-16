package checks

import (
	"crypto/tls"
	"testing"
)

func TestInspectTLSStateWithoutPeerCertificates(t *testing.T) {
	info := inspectTLSState(tls.ConnectionState{Version: tls.VersionTLS13}, "mx.example")
	if info == nil {
		t.Fatal("inspectTLSState returned nil")
	}
	if info.Version != "1.3" {
		t.Fatalf("version = %q, want 1.3", info.Version)
	}
	if info.SubjectCN != "" || len(info.SANs) != 0 {
		t.Fatalf("unexpected certificate identity: CN=%q SANs=%v", info.SubjectCN, info.SANs)
	}
}
