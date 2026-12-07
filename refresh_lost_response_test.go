package pkceflow_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
	"github.com/GyldendalDigital/go-pkceflow/oidctest"
)

// The provider rotates the refresh token and the response is lost on the way
// back, while a caller is still waiting for it. The provider then refuses the
// spent token. That refusal says nothing about revocation, so the session must
// keep its grace, and the spent token must not be presented again.
func TestRefresh_LostResponseWhileCallerWaitsKeepsSession(t *testing.T) {
	tests := []struct {
		name string
		loss oidctest.ResponseLoss
	}{
		{name: "client timeout while the provider holds the response", loss: oidctest.ResponseLossHang},
		{name: "connection reset", loss: oidctest.ResponseLossReset},
		{name: "gateway error page", loss: oidctest.ResponseLossBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := oidctest.NewFakeIDP(t,
				oidctest.WithClientID("test-app"),
				oidctest.WithRedirectURI(jwksTestRedirectURI),
				oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
			)
			store := &oidctest.MemoryStore{}
			emitter := &oidctest.RecordingEmitter{}
			client, err := pkceflow.New(pkceflow.Config{
				IssuerURL:   idp.IssuerURL(),
				ClientID:    "test-app",
				GracePeriod: 30 * 24 * time.Hour,
			}, oidctest.NewFakeFlowHandler(idp, jwksTestRedirectURI),
				pkceflow.WithTokenPersistence(store),
				pkceflow.WithEventEmitter(emitter),
				pkceflow.WithHTTPClient(&http.Client{Timeout: 200 * time.Millisecond}),
			)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			ctx := context.Background()
			if err := client.Init(ctx); err != nil {
				t.Fatalf("Init: %v", err)
			}
			if err := client.Login(ctx); err != nil {
				t.Fatalf("Login: %v", err)
			}
			before, err := store.Load()
			if err != nil {
				t.Fatalf("load before refresh: %v", err)
			}
			idp.Recorder.Reset()
			emitter.Reset()

			processed := idp.LoseNextRefreshResponse(tt.loss)
			if got := client.AccessToken(ctx); got != before.AccessToken {
				t.Fatalf("AccessToken after the lost response = %q, want the current token", got)
			}
			select {
			case <-processed:
			case <-time.After(2 * time.Second):
				t.Fatal("the provider did not process the refresh")
			}

			// The second refresh presents the spent token and is refused.
			if got := client.AccessToken(ctx); got != before.AccessToken {
				t.Fatalf("AccessToken after the refusal = %q, want the current token", got)
			}
			if emitter.HasEvent(pkceflow.EventSessionExpired) {
				t.Fatal("EventSessionExpired emitted for the refusal of a token the lost refresh spent")
			}
			after, err := store.Load()
			if err != nil {
				t.Fatalf("load after refusal: %v", err)
			}
			if after.RefreshToken != before.RefreshToken {
				t.Fatal("stored state changed; the refusal was committed as authoritative")
			}
			if status := client.AuthStatus(); !status.CanUseApp {
				t.Fatalf("AuthStatus = %+v, want the session still usable", status)
			}

			requests := len(idp.Recorder.RecordsFor("/token"))
			if requests != 2 {
				t.Fatalf("token requests = %d, want the lost refresh and the refused one", requests)
			}
			client.AccessToken(ctx)
			if got := len(idp.Recorder.RecordsFor("/token")); got != requests {
				t.Fatalf("token requests went from %d to %d; the spent token was presented again", requests, got)
			}
		})
	}
}
