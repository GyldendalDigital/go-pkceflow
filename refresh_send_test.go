package pkceflow

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// A refresh is inconclusive when its request may have reached the provider and
// no OAuth error code came back, whether or not a caller is still waiting. A
// rotating provider may have spent the token, so the refusal that follows must
// keep grace. A refresh that demonstrably never left the client cannot have
// spent anything, so the refusal that follows is authoritative and ends the
// session.
func TestRefreshOutcomeUnknownWhileCallerWaits(t *testing.T) {
	tests := []struct {
		name string
		// setup returns the token endpoint and HTTP client for the first
		// attempt.
		setup        func(t *testing.T, client *Client) (string, *http.Client)
		inconclusive bool
	}{
		{
			name: "connection reset after the request was written",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				return tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					resetConnection(w)
				}), freshHTTPClient()
			},
			inconclusive: true,
		},
		{
			name: "gateway error without an OAuth code",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				return tokenTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusBadGateway)
					_, _ = io.WriteString(w, "<html><body><h1>502 Bad Gateway</h1></body></html>")
				}), freshHTTPClient()
			},
			inconclusive: true,
		},
		{
			name: "client timeout while the provider holds the request",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				url := tokenTestServer(t, holdRequest)
				httpClient := freshHTTPClient()
				httpClient.Timeout = 100 * time.Millisecond
				return url, httpClient
			},
			inconclusive: true,
		},
		{
			name: "success status without a token",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				return tokenTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{}`)
				}), freshHTTPClient()
			},
			inconclusive: true,
		},
		{
			name: "transport that ignores the trace hooks",
			setup: func(*testing.T, *Client) (string, *http.Client) {
				return "http://token.invalid/token", &http.Client{Transport: roundTripFunc(
					func(*http.Request) (*http.Response, error) {
						return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
					},
				)}
			},
			inconclusive: true,
		},
		{
			name: "HTTP/2 client timeout while the provider holds the request",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				url, httpClient := http2TokenTestServer(t, holdRequest)
				httpClient.Timeout = 100 * time.Millisecond
				return url, httpClient
			},
			inconclusive: true,
		},
		{
			name: "HTTP/2 attempt deadline while the provider holds the request",
			setup: func(t *testing.T, client *Client) (string, *http.Client) {
				client.refreshAttemptTimeout = 100 * time.Millisecond
				return http2TokenTestServer(t, holdRequest)
			},
			inconclusive: true,
		},
		{
			name: "HTTP/2 gateway error without an OAuth code",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				return http2TokenTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusBadGateway)
				})
			},
			inconclusive: true,
		},
		{
			// A wrapper may report that it asked for a connection and then
			// send the request without the trace. Only net/http's own
			// Transport is trusted to report the write.
			name: "transport that fires only some trace hooks",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				url := tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					resetConnection(w)
				})
				inner := &http.Transport{}
				return url, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.GetConn != nil {
						trace.GetConn(r.URL.Host)
					}
					return inner.RoundTrip(r.Clone(context.Background()))
				})}
			},
			inconclusive: true,
		},
		{
			// The price of failing safe: behind a wrapper, a connection
			// attempt cut short by a deadline counts as possibly sent.
			name: "wrapped transport whose connection attempt runs out of the attempt deadline",
			setup: func(t *testing.T, client *Client) (string, *http.Client) {
				client.refreshAttemptTimeout = 100 * time.Millisecond
				inner := blockingDialClient(t).Transport
				return "http://token.example/token", &http.Client{Transport: roundTripFunc(inner.RoundTrip)}
			},
			inconclusive: true,
		},
		{
			name: "connection refused",
			setup: func(*testing.T, *Client) (string, *http.Client) {
				return "http://token.example/token", dialFailingClient(
					&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
				)
			},
		},
		{
			name: "provider host does not resolve",
			setup: func(*testing.T, *Client) (string, *http.Client) {
				return "http://token.example/token", dialFailingClient(&net.OpError{
					Op:  "dial",
					Net: "tcp",
					Err: &net.DNSError{Err: "no such host", Name: "token.example", IsNotFound: true},
				})
			},
		},
		{
			// A deadline that ends a connection attempt surfaces as a bare
			// context error, not a dial error. Only the trace shows that nothing
			// was written.
			name: "connection attempt runs out of the attempt deadline",
			setup: func(t *testing.T, client *Client) (string, *http.Client) {
				client.refreshAttemptTimeout = 100 * time.Millisecond
				return "http://token.example/token", blockingDialClient(t)
			},
		},
		{
			// A captive portal or intercepting proxy fails the handshake before
			// anything is written. That is not a dial error either.
			name: "TLS handshake fails",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("token request reached the server through an untrusted handshake")
				}))
				t.Cleanup(server.Close)
				return server.URL + "/token", freshHTTPClient()
			},
		},
		{
			name: "transport that ignores the trace hooks fails to dial",
			setup: func(*testing.T, *Client) (string, *http.Client) {
				return "http://token.invalid/token", &http.Client{Transport: roundTripFunc(
					func(*http.Request) (*http.Response, error) {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					},
				)}
			},
		},
		{
			name: "OAuth error code is an answer",
			setup: func(t *testing.T, _ *Client) (string, *http.Client) {
				return tokenTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
				}), freshHTTPClient()
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emitter := &recordingTestEmitter{}
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
			tokenURL, httpClient := tt.setup(t, client)
			setTokenEndpoint(client, tokenURL, httpClient)

			// The caller waits for the whole attempt.
			if token := client.AccessToken(context.Background()); token != state.AccessToken {
				t.Fatalf("AccessToken after the failed refresh = %q, want the grace token %q", token, state.AccessToken)
			}
			waitForRefreshAttemptIdle(t, client)
			client.mu.Lock()
			marked := client.refreshInconclusiveLocked(client.stateRevision)
			client.mu.Unlock()
			if marked != tt.inconclusive {
				t.Fatalf("generation marked inconclusive = %v, want %v", marked, tt.inconclusive)
			}

			assertRefusalAfterFailedRefresh(t, client, emitter, &state, tt.inconclusive)
		})
	}
}

// #108 marked every failure after the last caller left. A refresh that never
// left the client is conclusive however late it fails: the token was not
// presented, so the provider cannot have spent it.
func TestRefreshNeverSentIsConclusiveAfterEveryCallerLeft(t *testing.T) {
	emitter := &recordingTestEmitter{}
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
	dialing := make(chan struct{})
	release := make(chan struct{})
	setTokenEndpoint(client, "http://token.example/token", &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			close(dialing)
			<-release
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		},
	}})

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan string, 1)
	go func() { result <- client.AccessToken(ctx) }()
	waitForTestSignal(t, dialing, "refresh did not start dialing")
	cancel()
	waitForTestString(t, result, "AccessToken did not return after cancellation")
	close(release)
	waitForRefreshAttemptIdle(t, client)

	client.mu.Lock()
	marked := client.refreshInconclusiveLocked(client.stateRevision)
	client.mu.Unlock()
	if marked {
		t.Fatal("a refresh that failed to connect was marked inconclusive")
	}
	assertRefusalAfterFailedRefresh(t, client, emitter, &state, false)
}

// assertRefusalAfterFailedRefresh points the client at a provider that refuses
// the refresh token and checks the refusal's effect. After an inconclusive
// attempt it must keep grace, park the generation, and leave the stored token
// alone. Otherwise it ends the session.
func assertRefusalAfterFailedRefresh(
	t *testing.T,
	client *Client,
	emitter *recordingTestEmitter,
	state *TokenState,
	inconclusive bool,
) {
	t.Helper()
	var refusals atomic.Int32
	refusing := tokenTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		refusals.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	setTokenEndpoint(client, refusing, freshHTTPClient())

	token := client.AccessToken(context.Background())
	if got := refusals.Load(); got != 1 {
		t.Fatalf("token endpoint saw %d requests, want 1", got)
	}
	if !inconclusive {
		if token != "" {
			t.Fatalf("AccessToken = %q after an authoritative refusal, want none", token)
		}
		if expired := emitter.count(EventSessionExpired); expired != 1 {
			t.Fatalf("EventSessionExpired emitted %d times, want 1", expired)
		}
		return
	}

	if token != state.AccessToken {
		t.Fatalf("AccessToken = %q, want the grace token %q", token, state.AccessToken)
	}
	if expired := emitter.count(EventSessionExpired); expired != 0 {
		t.Fatalf("EventSessionExpired emitted %d times, want 0 for an ambiguous refusal", expired)
	}
	if persisted, _ := client.store.Load(); persisted.RefreshToken != state.RefreshToken {
		t.Fatalf("persisted refresh token = %q, want the untouched %q", persisted.RefreshToken, state.RefreshToken)
	}
	client.AccessToken(context.Background())
	if got := refusals.Load(); got != 1 {
		t.Fatalf("token endpoint saw %d requests; the parked generation was presented again", got)
	}
}

// tokenTestServer serves handler and returns its token endpoint URL.
func tokenTestServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL + "/token"
}

// http2TokenTestServer serves handler over HTTP/2 and returns its token
// endpoint URL and a client that trusts it. The client is a copy, so a test may
// change it.
func http2TokenTestServer(t *testing.T, handler http.HandlerFunc) (string, *http.Client) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("token request used %s, want HTTP/2", r.Proto)
		}
		handler(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	httpClient := *server.Client()
	return server.URL + "/token", &httpClient
}

// holdRequest reads the request and then answers nothing until the client
// gives up. Reading the body lets an HTTP/1.1 server notice the client hanging
// up.
func holdRequest(_ http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	select {
	case <-r.Context().Done():
	case <-time.After(2 * time.Second):
	}
}

// dialFailingClient uses net/http's Transport with a dialer that fails at once
// with err, as an unreachable provider does.
func dialFailingClient(err error) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, err
		},
	}}
}

// blockingDialClient uses net/http's Transport with a dialer that never
// connects. net/http detaches a dial from the request's cancellation, so the
// dialer also returns when the test ends.
func blockingDialClient(t *testing.T) *http.Client {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-stop:
				return nil, net.ErrClosed
			}
		},
	}}
}

// freshHTTPClient has its own Transport, so no connection is reused between
// requests a test means to keep apart.
func freshHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{}}
}

func setTokenEndpoint(client *Client, tokenURL string, httpClient *http.Client) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.oauth2.Endpoint.TokenURL = tokenURL
	client.httpClient = httpClient
}

// resetConnection closes the request's connection with a TCP reset and no
// response.
func resetConnection(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

// The trace is trusted only for net/http's own Transport, found the way oauth2
// finds the client. An explicit HTTP/1.1 and HTTP/2 protocol set keeps it
// trusted.
func TestTransportReportsWrites(t *testing.T) {
	withProtocols := func(set func(*http.Protocols)) *http.Client {
		var protocols http.Protocols
		set(&protocols)
		return &http.Client{Transport: &http.Transport{Protocols: &protocols}}
	}
	tests := []struct {
		name   string
		client *http.Client
		want   bool
	}{
		{name: "no client on the context uses the default transport", want: true},
		{name: "client without a transport", client: &http.Client{}, want: true},
		{name: "net/http Transport", client: freshHTTPClient(), want: true},
		{
			name: "HTTP/1.1 and HTTP/2",
			client: withProtocols(func(p *http.Protocols) {
				p.SetHTTP1(true)
				p.SetHTTP2(true)
			}),
			want: true,
		},
		{
			name:   "unencrypted HTTP/2",
			client: withProtocols(func(p *http.Protocols) { p.SetUnencryptedHTTP2(true) }),
			want:   true,
		},
		{
			name: "wrapper around net/http Transport",
			client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return http.DefaultTransport.RoundTrip(r)
			})},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.client != nil {
				ctx = context.WithValue(ctx, oauth2.HTTPClient, tt.client)
			}
			if got := transportReportsWrites(ctx); got != tt.want {
				t.Fatalf("transportReportsWrites = %v, want %v", got, tt.want)
			}
		})
	}
}
