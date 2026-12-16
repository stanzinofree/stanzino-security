// Package httpx centralizza i client HTTP usati dai probe esterni.
package httpx

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"
)

var (
	transportOnce   sync.Once
	sharedTransport *http.Transport
)

func transport() *http.Transport {
	transportOnce.Do(func() {
		sharedTransport = &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			IdleConnTimeout:     30 * time.Second,
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
		}
	})
	return sharedTransport
}

// Timeout predefiniti per classe di probe.
const (
	TimeoutShort  = 5 * time.Second  // MTA-STS policy fetch
	TimeoutMedium = 8 * time.Second  // ip-api geo batch
	TimeoutLong   = 10 * time.Second // RDAP / DoH default
	TimeoutCT     = 15 * time.Second // CT log queries (slower endpoints)
)

// New restituisce un client con timeout dedicato e transport TLS 1.2+ condiviso.
func New(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: transport(),
	}
}
