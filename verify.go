package pkceflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// errAzpMismatch reports an ID token whose authorized-party claim does not name
// this client. Deliberately unexported: IsPermanentError already answers the
// actionable question on the refresh path, and the pre-1.0 API should not grow a
// sentinel that the RC boundary would then freeze.
var errAzpMismatch = errors.New("pkceflow: ID token azp claim does not authorize this client")

// verifyIDToken verifies raw and then enforces the authorized-party rules of
// OIDC Core 3.1.3.7 steps 4 and 5, which go-oidc does not implement: its
// verifier only checks that the client ID appears in aud, and says so explicitly
// in its own documentation.
//
// The verifier is a parameter rather than a read of c.verifier because both call
// sites capture it when their operation starts, so a concurrent Init cannot swap
// the verifier midway through a login or refresh.
//
// Rules: azp absent is accepted for a single-audience token and rejected for a
// multi-audience one, where the spec requires it; azp present must be a string
// equal to the configured client ID.
func (c *Client) verifyIDToken(
	ctx context.Context,
	verifier *oidc.IDTokenVerifier,
	raw string,
) (*oidc.IDToken, error) {
	idToken, err := verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}

	// Read the claim set go-oidc already verified rather than decoding the raw
	// token a second time. A map, not a typed struct: a struct field cannot
	// distinguish an absent azp from one that is present but not a string,
	// because encoding/json fails the whole payload on a type mismatch.
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("pkceflow: reading ID token claims: %w", err)
	}

	if err := c.checkAuthorizedParty(claims, idToken.Audience); err != nil {
		return nil, err
	}
	return idToken, nil
}

// checkAuthorizedParty applies the authorized-party rules to an already-verified
// claim set. Split out from verifyIDToken so the rules can be exercised without
// a signed token.
func (c *Client) checkAuthorizedParty(claims map[string]any, audience []string) error {
	value, present := claims["azp"]
	if !present {
		if len(audience) > 1 {
			c.logger.Warn(
				"ID token has multiple audiences but no azp claim",
				"audiences", len(audience),
			)
			return fmt.Errorf("%w: multiple audiences require azp", errAzpMismatch)
		}
		return nil
	}

	azp, ok := value.(string)
	if !ok {
		c.logger.Warn("ID token azp claim is not a string")
		return fmt.Errorf("%w: azp is not a string", errAzpMismatch)
	}
	if azp != c.config.ClientID {
		// Neither value is a secret; the client ID already appears in
		// Config.RedactedString. Logging both is what makes a provider
		// misconfiguration diagnosable in the field, where the error itself may
		// be flattened into a generic failure by the consuming application.
		c.logger.Warn(
			"ID token azp claim names a different client",
			"configured_client_id", c.config.ClientID,
			"received_azp", azp,
		)
		return fmt.Errorf("%w: azp names another client", errAzpMismatch)
	}
	return nil
}

// newIDTokenVerifier builds the verifier Init commits. It matches what
// provider.Verifier returns: the same issuer, the discovered jwks_uri, the
// discovered signing algorithms that go-oidc supports, and a key set that uses
// the discovery request's HTTP client but never its cancellation. The one
// difference is that the key set is wrapped in keyFetchKeySet, so a refresh can
// tell a failure to fetch the provider's signing keys apart from an ID token
// that does not verify. go-oidc keeps its own key set unexported, so it cannot
// be wrapped instead.
//
// The exception is a discovered issuer that differs from the configured one.
// oidc.NewProvider accepts that only when the context carries
// oidc.InsecureIssuerURLContext, and go-oidc then verifies against the
// override, which it does not expose. provider.Verifier itself is returned in
// that case, so a key-fetch failure stays an integrity failure there.
//
// ctx is the context discovery ran with. Only its HTTP client is kept, as
// provider.Verifier keeps only the provider's: the key set fetches keys for as
// long as the verifier is in use, long after Init's context has ended, and
// should not hold on to it.
func newIDTokenVerifier(
	ctx context.Context,
	provider *oidc.Provider,
	issuer string,
	clientID string,
) (*oidc.IDTokenVerifier, error) {
	// oidc.NewProvider has already decoded these fields with these types, so
	// this cannot fail for a provider it returned.
	var metadata struct {
		Issuer     string   `json:"issuer"`
		JWKSURL    string   `json:"jwks_uri"`
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("pkceflow: reading signing metadata from discovery: %w", err)
	}
	if metadata.Issuer != issuer {
		return provider.Verifier(&oidc.Config{ClientID: clientID}), nil
	}

	keyCtx := context.Background()
	if httpClient, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok {
		keyCtx = oidc.ClientContext(keyCtx, httpClient)
	}
	keys := keyFetchKeySet{keys: oidc.NewRemoteKeySet(keyCtx, metadata.JWKSURL)}

	return oidc.NewVerifier(issuer, keys, &oidc.Config{
		ClientID:             clientID,
		SupportedSigningAlgs: supportedSigningAlgorithms(metadata.Algorithms),
	}), nil
}

// goOIDCSigningAlgorithms lists the algorithms go-oidc can verify. It repeats
// go-oidc's unexported list so the discovered algorithms are filtered exactly as
// provider.Verifier filters them. An algorithm missing here is only ever
// rejected, never accepted.
var goOIDCSigningAlgorithms = map[string]bool{
	oidc.RS256: true,
	oidc.RS384: true,
	oidc.RS512: true,
	oidc.ES256: true,
	oidc.ES384: true,
	oidc.ES512: true,
	oidc.PS256: true,
	oidc.PS384: true,
	oidc.PS512: true,
	oidc.EdDSA: true,
}

// supportedSigningAlgorithms keeps the discovered algorithms go-oidc supports.
// Unsupported values such as HS256 or none are dropped. An empty result leaves
// go-oidc's default, RS256 only, as provider.Verifier does.
func supportedSigningAlgorithms(discovered []string) []string {
	var algorithms []string
	for _, algorithm := range discovered {
		if goOIDCSigningAlgorithms[algorithm] {
			algorithms = append(algorithms, algorithm)
		}
	}
	return algorithms
}

// keyFetchKeySet wraps the remote key set so a failure to fetch the provider's
// signing keys can be told apart from a signature that does not verify.
//
// IDTokenVerifier.Verify flattens the key set's error with %v, so the
// distinction has to be recorded before the error reaches it. go-oidc's
// RemoteKeySet wraps a fetch failure ("fetching keys %w"), including the
// caller's context ending while it waits for keys, and reports a signature that
// verifies against none of the fetched keys with a plain errors.New. The
// difference is structural, not textual. TestKeyFetchClassification pins it, so
// a go-oidc upgrade that changes it fails loudly.
type keyFetchKeySet struct {
	keys oidc.KeySet
}

func (k keyFetchKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.keys.VerifySignature(ctx, jwt)
	if err != nil && errors.Unwrap(err) != nil {
		if probe, ok := ctx.Value(keyFetchProbeKey{}).(*keyFetchProbe); ok {
			probe.err = err
		}
	}
	return payload, err
}

type keyFetchProbeKey struct{}

// keyFetchProbe records, for one verification, that the provider's signing keys
// could not be fetched. Verify calls the key set synchronously, so the probe is
// written and read on the same goroutine.
type keyFetchProbe struct {
	err error
}

// withKeyFetchProbe returns a context whose verification records a key-fetch
// failure in the returned probe.
func withKeyFetchProbe(ctx context.Context) (context.Context, *keyFetchProbe) {
	probe := &keyFetchProbe{}
	return context.WithValue(ctx, keyFetchProbeKey{}, probe), probe
}
