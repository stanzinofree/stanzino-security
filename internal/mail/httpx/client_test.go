package httpx

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"
)

func TestNewUsesSafeSharedTransport(t *testing.T) {
	short := New(TimeoutShort)
	long := New(TimeoutLong)

	if short.Timeout != TimeoutShort || long.Timeout != TimeoutLong {
		t.Fatalf("client timeouts = %v and %v, want %v and %v", short.Timeout, long.Timeout, TimeoutShort, TimeoutLong)
	}
	if short.Transport != long.Transport {
		t.Fatal("clients should share the connection pool")
	}
	transport, ok := short.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", short.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS minimum = %v, want TLS 1.2", transport.TLSClientConfig)
	}
	if transport.IdleConnTimeout != 30*time.Second {
		t.Fatalf("idle connection timeout = %v, want 30s", transport.IdleConnTimeout)
	}
}
