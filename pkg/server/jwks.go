package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	jwksCacheTTL = 5 * time.Minute
	// jwksMinRefresh limits refetches triggered by an unknown key ID, so a
	// stream of forged tokens cannot turn the server into a request amplifier.
	jwksMinRefresh = 30 * time.Second
	maxJWKSSize    = 1024 * 1024
)

// jwksSource caches the key set at a JWKS URL.
type jwksSource struct {
	url    string
	client *http.Client
	now    func() time.Time

	mtx       sync.Mutex
	keys      *jose.JSONWebKeySet
	fetchedAt time.Time
}

func newJWKSSource(url string, client *http.Client) *jwksSource {
	return &jwksSource{url: url, client: client, now: time.Now}
}

// keysFor returns the cached key set. It refetches the set when the cache is
// stale, or when kid is not in the set and the last fetch is old enough. This
// picks up a rotated signing key without a restart.
func (s *jwksSource) keysFor(ctx context.Context, kid string) (*jose.JSONWebKeySet, error) {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	age := s.now().Sub(s.fetchedAt)
	stale := s.keys == nil || age > jwksCacheTTL
	missing := s.keys != nil && len(s.keys.Key(kid)) == 0 && age > jwksMinRefresh
	if !stale && !missing {
		return s.keys, nil
	}

	keys, err := s.fetch(ctx)
	if err != nil {
		if s.keys != nil && !stale {
			return s.keys, nil
		}
		return nil, err
	}
	s.keys = keys
	s.fetchedAt = s.now()
	return keys, nil
}

func (s *jwksSource) fetch(ctx context.Context) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSSize))
	if err != nil {
		return nil, fmt.Errorf("read JWKS: %w", err)
	}
	keys := new(jose.JSONWebKeySet)
	if err := json.Unmarshal(body, keys); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}
	return keys, nil
}
