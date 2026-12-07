package pkceflow

import "time"

// TokenState holds the tokens and metadata from an OIDC authentication.
// This is what gets persisted by TokenPersistence and held in memory by Client.
//
// A TokenPersistence implementation must store and return every exported field;
// see TokenPersistence.
type TokenState struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	IDToken      string    `json:"id_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	LastAuthAt   time.Time `json:"last_auth_at"`

	// RefreshInFlight records that RefreshToken may have been sent to the
	// provider in a refresh whose outcome was never saved. Client sets it only
	// in persisted state: it saves the current state with RefreshInFlight set
	// before sending the first refresh request for that state. Saving the
	// refreshed state, a refused session, or a Login's state clears it, and
	// Logout deletes the stored state. After a session-integrity failure the
	// state is saved again without it. Any other failed refresh leaves it set.
	//
	// RestoreSession treats a set RefreshInFlight as an unknown outcome. A
	// provider that rotates refresh tokens may have spent RefreshToken in that
	// refresh, so a later refusal of it keeps grace instead of ending the
	// session. Applications do not set it.
	RefreshInFlight bool `json:"refresh_in_flight,omitempty"`

	// NeedsLogin records that the provider refused the refresh token while
	// Config.RefreshRefusal was RefusalKeepsGrace. RefreshToken is then empty,
	// so the session cannot be renewed, but it stays usable until its grace
	// period ends (LastAuthAt plus Config.GracePeriod): the access token while
	// it is valid (until 30 seconds before ExpiresAt), and the session in grace
	// after that. When grace ends, the
	// refresh loop replaces the state with a refused session and emits
	// EventSessionExpired. Login clears it.
	//
	// Unlike RefreshInFlight, it is held in memory too. Applications do not set
	// it; read AuthStatusResult.NeedsLogin instead.
	NeedsLogin bool `json:"needs_login,omitempty"`
}

// IsZero reports whether the token state is empty (no tokens stored).
func (ts *TokenState) IsZero() bool {
	return ts.AccessToken == "" && ts.RefreshToken == "" && ts.IDToken == ""
}

// AuthStatusResult reports the current authentication state.
// Consumers use this to decide UI behavior (show login, show grace warning, etc.).
type AuthStatusResult struct {
	// Valid is true when the access token has not expired (with 30s buffer).
	Valid bool `json:"valid"`

	// GraceMode is true when the token is expired but within the configured
	// grace period. Only possible when Config.GracePeriod > 0. Once the
	// provider has refused the refresh token itself, it is true only under
	// RefusalKeepsGrace.
	GraceMode bool `json:"grace_mode"`

	// GraceDaysLeft is the number of days remaining in the grace period.
	// Zero when not in grace mode.
	GraceDaysLeft int `json:"grace_days_left"`

	// CanUseApp is true when the user has a usable session (Valid || GraceMode).
	CanUseApp bool `json:"can_use_app"`

	// NeedsLogin is true when the provider has refused the refresh token, the
	// session is still usable, and the user should be asked to sign in again
	// when convenient. It is set only under RefusalKeepsGrace, survives a
	// restart, and implies CanUseApp: when grace runs out both turn false.
	NeedsLogin bool `json:"needs_login"`
}
