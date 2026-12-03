package pkceflow

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// jwksTestServer serves a fixed JWKS response. A blocking server holds each
// request until the test ends, so a fetch can only end by its caller giving up.
func jwksTestServer(t *testing.T, status int, body []byte, block bool) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if block {
			<-release
		}
		if status != http.StatusOK {
			http.Error(w, "unavailable", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	// Cleanups run last-registered first: release blocked handlers before
	// Close waits for them.
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	return server
}

func newKeyFetchTestVerifier(jwksURL string) *oidc.IDTokenVerifier {
	return oidc.NewVerifier(
		initTestIssuer,
		keyFetchKeySet{keys: oidc.NewRemoteKeySet(context.Background(), jwksURL)},
		&oidc.Config{ClientID: "test-client", SupportedSigningAlgs: []string{oidc.RS256}},
	)
}

func generateKeyFetchTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

// The classification depends on how go-oidc's RemoteKeySet shapes its errors: a
// failed fetch is wrapped, a signature that verifies against no fetched key is
// not. This pins that structure, so a go-oidc upgrade that changes it fails here
// instead of silently turning key-fetch failures back into integrity failures,
// or forged signatures into key-fetch failures.
func TestKeyFetchClassification(t *testing.T) {
	signingKey := generateKeyFetchTestKey(t)
	otherKey := generateKeyFetchTestKey(t)
	rawIDToken := signInitTestIDToken(t, signingKey, "k1", "RS256")

	tests := []struct {
		name             string
		status           int
		jwks             []byte
		block            bool
		wantErr          bool
		wantFetchFailure bool
	}{
		{
			name:   "signature verifies against fetched keys",
			status: http.StatusOK,
			jwks:   initTestJWKS(t, &signingKey.PublicKey, "k1"),
		},
		{
			name:             "endpoint fails",
			status:           http.StatusServiceUnavailable,
			wantErr:          true,
			wantFetchFailure: true,
		},
		{
			name:             "caller gives up while keys are fetched",
			status:           http.StatusOK,
			jwks:             initTestJWKS(t, &signingKey.PublicKey, "k1"),
			block:            true,
			wantErr:          true,
			wantFetchFailure: true,
		},
		{
			name:    "fetched key under the same kid does not verify",
			status:  http.StatusOK,
			jwks:    initTestJWKS(t, &otherKey.PublicKey, "k1"),
			wantErr: true,
		},
		{
			name:    "fetched keys lack the token's kid",
			status:  http.StatusOK,
			jwks:    initTestJWKS(t, &signingKey.PublicKey, "k2"),
			wantErr: true,
		},
		{
			name:             "key set is not JSON",
			status:           http.StatusOK,
			jwks:             []byte("<html>maintenance</html>"),
			wantErr:          true,
			wantFetchFailure: true,
		},
		{
			// go-jose v4.1.6 and later reject an RSA modulus over 4096 bits,
			// and go-oidc then fails to load the whole set, even though the
			// token's own key is valid. The CHANGELOG documents this.
			name:             "key set holds an RSA key over 4096 bits",
			status:           http.StatusOK,
			jwks:             oversizeRSAJWKS(t, &signingKey.PublicKey, "k1"),
			wantErr:          true,
			wantFetchFailure: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := jwksTestServer(t, tt.status, tt.jwks, tt.block)
			verifier := newKeyFetchTestVerifier(server.URL)

			// Only the blocking case should end by its deadline. The others
			// get room, so a slow runner cannot turn a mismatch into a
			// key-fetch failure.
			timeout := 10 * time.Second
			if tt.block {
				timeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			verifyCtx, probe := withKeyFetchProbe(ctx)
			_, err := verifier.Verify(verifyCtx, rawIDToken)

			if (err != nil) != tt.wantErr {
				t.Fatalf("Verify error = %v, want error %v", err, tt.wantErr)
			}
			if got := probe.err != nil; got != tt.wantFetchFailure {
				t.Fatalf("key-fetch failure recorded = %v (%v), want %v", got, probe.err, tt.wantFetchFailure)
			}
		})
	}
}

// oversizeRSAJWKS returns a key set holding the valid signing key and a second
// RS256 key whose modulus is one bit over go-jose's 4096-bit default cap. The
// oversize modulus is not a real key; only its length matters.
func oversizeRSAJWKS(t *testing.T, publicKey *rsa.PublicKey, keyID string) []byte {
	t.Helper()
	oversize := new(big.Int).SetBit(big.NewInt(1), 4096, 1)
	encode := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.Bytes()) }
	exponent := encode(big.NewInt(int64(publicKey.E)))
	return marshalInitTestJSON(t, struct {
		Keys []initTestJSONWebKey `json:"keys"`
	}{Keys: []initTestJSONWebKey{
		{KeyType: "RSA", KeyID: keyID, Use: "sig", Algorithm: "RS256", Modulus: encode(publicKey.N), Exponent: exponent},
		{KeyType: "RSA", KeyID: "oversize", Use: "sig", Algorithm: "RS256", Modulus: encode(oversize), Exponent: exponent},
	}})
}

// A signature that fails against a cached key makes go-oidc fetch the keys
// again before deciding. If that fetch fails, the signature was never checked
// against the provider's current keys, so it counts as a key-fetch failure and
// the token is discarded unread rather than ending the session.
func TestKeyFetchFailureAfterCachedKeyMismatch(t *testing.T) {
	signingKey := generateKeyFetchTestKey(t)
	otherKey := generateKeyFetchTestKey(t)
	var unavailable atomic.Bool
	jwks := initTestJWKS(t, &signingKey.PublicKey, "k1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unavailable.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(server.Close)
	verifier := newKeyFetchTestVerifier(server.URL)

	if _, err := verifier.Verify(context.Background(), signInitTestIDToken(t, signingKey, "k1", "RS256")); err != nil {
		t.Fatalf("caching k1: %v", err)
	}
	unavailable.Store(true)

	verifyCtx, probe := withKeyFetchProbe(context.Background())
	if _, err := verifier.Verify(verifyCtx, signInitTestIDToken(t, otherKey, "k1", "RS256")); err == nil {
		t.Fatal("Verify accepted a signature that matches no key")
	}
	if probe.err == nil {
		t.Fatal("failed re-fetch after a cached-key mismatch was not recorded as a key-fetch failure")
	}
}

func TestSupportedSigningAlgorithms(t *testing.T) {
	tests := []struct {
		name       string
		discovered []string
		want       []string
	}{
		{name: "none discovered", discovered: nil, want: nil},
		{
			name:       "unsupported values dropped, order kept",
			discovered: []string{"HS256", "ES256", "none", "RS256", "EdDSA"},
			want:       []string{"ES256", "RS256", "EdDSA"},
		},
		{name: "only unsupported values", discovered: []string{"HS256", "none"}, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := supportedSigningAlgorithms(tt.discovered); !slices.Equal(got, tt.want) {
				t.Fatalf("supportedSigningAlgorithms(%q) = %q, want %q", tt.discovered, got, tt.want)
			}
		})
	}
}

// countingTransport counts the requests that reach it, by path.
type countingTransport struct {
	jwks atomic.Int32
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/jwks" {
		c.jwks.Add(1)
	}
	return http.DefaultTransport.RoundTrip(req)
}

// newIDTokenVerifier must behave as provider.Verifier does: verify with the
// discovered signing algorithms, and fetch keys through the discovery request's
// HTTP client but not under its context, which ends with Init.
func TestNewIDTokenVerifier(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	rsaKey := generateKeyFetchTestKey(t)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &ecKey.PublicKey, KeyID: "ec-key", Algorithm: "ES256", Use: "sig"},
		{Key: &rsaKey.PublicKey, KeyID: "rsa-key", Algorithm: "RS256", Use: "sig"},
	}})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                server.URL,
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"jwks_uri":                              server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"HS256", "ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})

	transport := &countingTransport{}
	discoveryCtx, endInit := context.WithCancel(
		oidc.ClientContext(context.Background(), &http.Client{Transport: transport}),
	)
	provider, err := oidc.NewProvider(discoveryCtx, server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	verifier, err := newIDTokenVerifier(discoveryCtx, provider, server.URL, "test-client")
	if err != nil {
		t.Fatalf("newIDTokenVerifier: %v", err)
	}
	endInit()

	claims, err := json.Marshal(map[string]any{
		"iss": server.URL,
		"sub": "test-user",
		"aud": "test-client",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	sign := func(algorithm jose.SignatureAlgorithm, key any, keyID string) string {
		t.Helper()
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: algorithm, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID),
		)
		if err != nil {
			t.Fatalf("new signer: %v", err)
		}
		signed, err := signer.Sign(claims)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return raw
	}

	idToken, err := verifier.Verify(context.Background(), sign(jose.ES256, ecKey, "ec-key"))
	if err != nil {
		t.Fatalf("ES256 ID token under an ES256 policy: %v", err)
	}
	if idToken.Subject != "test-user" {
		t.Fatalf("subject = %q, want test-user", idToken.Subject)
	}
	if transport.jwks.Load() == 0 {
		t.Fatal("keys were not fetched through the discovery request's HTTP client")
	}

	// RS256 is go-oidc's default when no algorithms are passed. Rejecting it
	// here shows the discovered policy reached the verifier.
	if _, err := verifier.Verify(context.Background(), sign(jose.RS256, rsaKey, "rsa-key")); err == nil {
		t.Fatal("RS256 ID token accepted outside the discovered ES256 policy")
	}
}

// oidc.NewProvider accepts a discovered issuer that differs from the configured
// one only under oidc.InsecureIssuerURLContext, and go-oidc then verifies
// against the override, which it does not expose. newIDTokenVerifier must fall
// back to provider.Verifier there rather than verify against the wrong issuer.
func TestNewIDTokenVerifierUnderIssuerOverride(t *testing.T) {
	const tokenIssuer = initTestIssuer
	signingKey := generateKeyFetchTestKey(t)
	jwks := initTestJWKS(t, &signingKey.PublicKey, "k1")

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                "https://discovered.example/{tenant}",
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"jwks_uri":                              server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})

	ctx := oidc.InsecureIssuerURLContext(context.Background(), tokenIssuer)
	provider, err := oidc.NewProvider(ctx, server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	verifier, err := newIDTokenVerifier(ctx, provider, server.URL, "test-client")
	if err != nil {
		t.Fatalf("newIDTokenVerifier: %v", err)
	}
	if _, err := verifier.Verify(context.Background(), signInitTestIDToken(t, signingKey, "k1", "RS256")); err != nil {
		t.Fatalf("ID token from the override issuer: %v", err)
	}
}

// When discovery lists only algorithms go-oidc cannot verify, such as HS256,
// go-oidc drops them all when it builds the provider and provider.Verifier falls
// back to RS256, the one algorithm OIDC requires. newIDTokenVerifier must do
// the same, not reject every token. Accepting RS256 there admits nothing
// unsigned: the token must still verify against a key the provider publishes.
// This pins the parity, so a go-oidc release that changes its own default
// shows up here.
func TestNewIDTokenVerifierMatchesProviderVerifierWithoutSupportedAlgorithms(t *testing.T) {
	signingKey := generateKeyFetchTestKey(t)
	jwks := initTestJWKS(t, &signingKey.PublicKey, "k1")

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                server.URL,
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"jwks_uri":                              server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"HS256", "none"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})

	provider, err := oidc.NewProvider(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	ours, err := newIDTokenVerifier(context.Background(), provider, server.URL, "test-client")
	if err != nil {
		t.Fatalf("newIDTokenVerifier: %v", err)
	}
	theirs := provider.Verifier(&oidc.Config{ClientID: "test-client"})

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: signingKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"),
	)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": server.URL,
		"sub": "test-user",
		"aud": "test-client",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	rawIDToken, err := signed.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	_, oursErr := ours.Verify(context.Background(), rawIDToken)
	_, theirsErr := theirs.Verify(context.Background(), rawIDToken)
	if (oursErr == nil) != (theirsErr == nil) {
		t.Fatalf("newIDTokenVerifier error = %v, provider.Verifier error = %v; want the same outcome", oursErr, theirsErr)
	}
	if theirsErr != nil {
		t.Fatalf("provider.Verifier rejected an RS256 token under an HS256-only discovery: %v; go-oidc's default changed", theirsErr)
	}
}

// The provider has answered and rotated, but the attempt's own deadline passes
// while the refreshed ID token's signing keys are fetched, as on the first
// refresh after a restart, when the key cache is empty. Nothing was found wrong
// with the token, so the rotated tokens are committed and the previously
// verified ID token is kept.
func TestDeadlineDuringKeyFetchKeepsRotatedTokens(t *testing.T) {
	signingKey := generateKeyFetchTestKey(t)
	jwks := jwksTestServer(t, http.StatusOK, initTestJWKS(t, &signingKey.PublicKey, "k1"), true)

	store := &memoryStore{}
	client, snapshot, endpoint := newRefreshConcurrencyClient(t, store, nil)
	seedPreviousIDToken(t, client, store, &snapshot, signInitTestIDToken(t, signingKey, "k1", "RS256"))
	endpoint.idToken = signInitTestIDToken(t, signingKey, "k1", "RS256")
	endpoint.unblock()
	client.verifier = newKeyFetchTestVerifier(jwks.URL)
	client.refreshAttemptTimeout = 100 * time.Millisecond

	state, err := client.refresh(context.Background(), &snapshot)
	if err != nil {
		t.Fatalf("refresh error = %v, want the rotated tokens committed", err)
	}
	if state.AccessToken != "access-1" || state.RefreshToken != "refresh-1" {
		t.Fatalf("refreshed tokens = %q/%q, want access-1/refresh-1", state.AccessToken, state.RefreshToken)
	}
	if state.IDToken != snapshot.IDToken {
		t.Fatalf("ID token = %q, want the previous ID token %q", state.IDToken, snapshot.IDToken)
	}
	persisted, err := store.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if persisted.RefreshToken != "refresh-1" || persisted.IDToken != snapshot.IDToken {
		t.Fatalf("persisted = %q/%q, want refresh-1 with the previous ID token", persisted.RefreshToken, persisted.IDToken)
	}
	client.mu.Lock()
	integrity := client.refreshIntegrityBlockedLocked()
	client.mu.Unlock()
	if integrity {
		t.Fatal("generation is integrity-blocked after its own deadline cut the key fetch short")
	}
}

// seedPreviousIDToken replaces the fixture's placeholder ID token, which is not
// a JWT, with raw in memory, in the snapshot and in the store.
func seedPreviousIDToken(t *testing.T, client *Client, store TokenPersistence, snapshot *TokenState, raw string) {
	t.Helper()
	snapshot.IDToken = raw
	client.state.IDToken = raw
	if err := store.Save(*snapshot); err != nil {
		t.Fatalf("seed store: %v", err)
	}
}

// unsignedTestJWT builds a JWT-shaped token with the given claims and no valid
// signature, enough for DecodeIDToken.
func unsignedTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc(payload) + "." + enc([]byte("sig"))
}

// A key-fetch failure keeps the session only when the previous ID token passes
// the same checks a verified refresh applies to it. A signature that verifies
// against no fetched key never does.
func TestRefreshedIDTokenFailsClosed(t *testing.T) {
	signingKey := generateKeyFetchTestKey(t)
	otherKey := generateKeyFetchTestKey(t)
	validPrevious := signInitTestIDToken(t, signingKey, "k1", "RS256")

	tests := []struct {
		name            string
		status          int
		jwks            []byte
		previousIDToken string
	}{
		{
			name:            "fetched key does not verify the signature",
			status:          http.StatusOK,
			jwks:            initTestJWKS(t, &otherKey.PublicKey, "k1"),
			previousIDToken: validPrevious,
		},
		{
			name:            "keys unavailable and no previous ID token",
			status:          http.StatusServiceUnavailable,
			previousIDToken: "",
		},
		{
			name:            "keys unavailable and previous ID token unreadable",
			status:          http.StatusServiceUnavailable,
			previousIDToken: "not-a-jwt",
		},
		{
			name:            "keys unavailable and previous ID token has no subject",
			status:          http.StatusServiceUnavailable,
			previousIDToken: unsignedTestJWT(t, map[string]any{"iss": initTestIssuer}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jwks := jwksTestServer(t, tt.status, tt.jwks, false)

			store := &memoryStore{}
			client, snapshot, endpoint := newRefreshConcurrencyClient(t, store, nil)
			seedPreviousIDToken(t, client, store, &snapshot, tt.previousIDToken)
			endpoint.idToken = signInitTestIDToken(t, signingKey, "k1", "RS256")
			endpoint.unblock()
			client.verifier = newKeyFetchTestVerifier(jwks.URL)

			_, err := client.refresh(context.Background(), &snapshot)
			if !isSessionIntegrityError(err) {
				t.Fatalf("refresh error = %v, want a session-integrity failure", err)
			}
			persisted, err := store.Load()
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if persisted.RefreshToken != snapshot.RefreshToken {
				t.Fatalf("persisted refresh token = %q, want %q unchanged", persisted.RefreshToken, snapshot.RefreshToken)
			}
		})
	}
}
