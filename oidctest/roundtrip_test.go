package oidctest

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
)

func TestCheckStoreRoundTripPassesForTheBundledStores(t *testing.T) {
	stores := map[string]pkceflow.TokenPersistence{
		"MemoryStore":  &MemoryStore{},
		"FailingStore": &FailingStore{},
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			if err := CheckStoreRoundTrip(store); err != nil {
				t.Fatalf("CheckStoreRoundTrip: %v", err)
			}
			state, err := store.Load()
			if err != nil {
				t.Fatalf("Load after the check: %v", err)
			}
			if state != (pkceflow.TokenState{}) {
				t.Fatalf("store still holds %+v after the check, want it deleted", state)
			}
		})
	}
}

func TestCheckStoreRoundTripNamesLostFields(t *testing.T) {
	tests := []struct {
		name  string
		store pkceflow.TokenPersistence
		want  []string
	}{
		{
			name:  "store copies only the fields it knows",
			store: &fieldCopyingStore{},
			want:  []string{"RefreshInFlight", "NeedsLogin"},
		},
		{
			name:  "store reads back nothing",
			store: &forgetfulStore{},
			want: []string{
				"AccessToken", "RefreshToken", "IDToken",
				"ExpiresAt", "LastAuthAt", "RefreshInFlight", "NeedsLogin",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckStoreRoundTrip(tt.store)
			if err == nil {
				t.Fatal("CheckStoreRoundTrip passed a store that loses fields")
			}
			_, list, ok := strings.Cut(err.Error(), "did not keep TokenState fields: ")
			if !ok {
				t.Fatalf("error = %q, want it to list the lost fields", err)
			}
			if got := strings.Split(list, ", "); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("lost fields = %q, want %q", got, tt.want)
			}
		})
	}
}

// A store may hand back times in another location, or without the monotonic
// reading; the instant is what must survive.
func TestCheckStoreRoundTripComparesInstants(t *testing.T) {
	if err := CheckStoreRoundTrip(&relocatingStore{}); err != nil {
		t.Fatalf("CheckStoreRoundTrip: %v", err)
	}
}

func TestCheckStoreRoundTripReportsStoreErrors(t *testing.T) {
	errUnavailable := errors.New("store unavailable")
	tests := []struct {
		name string
		arm  func(*FailingStore)
		want string
	}{
		{"Save", func(s *FailingStore) { s.SetSaveErr(errUnavailable) }, "Save"},
		{"Load", func(s *FailingStore) { s.SetLoadErr(errUnavailable) }, "Load"},
		{"Delete", func(s *FailingStore) { s.SetDeleteErr(errUnavailable) }, "Delete"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &FailingStore{}
			tt.arm(store)
			err := CheckStoreRoundTrip(store)
			if !errors.Is(err, errUnavailable) {
				t.Fatalf("error = %v, want it to wrap the store's error", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want it to name %s", err, tt.want)
			}
		})
	}
}

// filledTokenState must cover every exported field. A field type it has no
// value for fails here, prompting an update when TokenState grows.
func TestFilledTokenStateSetsEveryExportedField(t *testing.T) {
	state, err := filledTokenState()
	if err != nil {
		t.Fatalf("filledTokenState: %v", err)
	}
	value := reflect.ValueOf(state)
	seen := make(map[any]string)
	for i := range value.NumField() {
		field := value.Type().Field(i)
		if !field.IsExported() {
			continue
		}
		if value.Field(i).IsZero() {
			t.Errorf("field %s is zero", field.Name)
		}
		if field.Type.Kind() == reflect.Bool {
			continue
		}
		key := value.Field(i).Interface()
		if other, ok := seen[key]; ok {
			t.Errorf("fields %s and %s share a value; a store swapping them would pass", other, field.Name)
		}
		seen[key] = field.Name
	}
}

// fieldCopyingStore maps the fields it was written for one at a time, as a
// store with its own record type might, and so drops any added later.
type fieldCopyingStore struct {
	mu    sync.Mutex
	saved struct {
		access, refresh, id string
		expires, lastAuth   time.Time
	}
}

func (s *fieldCopyingStore) Save(state pkceflow.TokenState) error { //nolint:gocritic // hugeParam: interface requires value parameter
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved.access = state.AccessToken
	s.saved.refresh = state.RefreshToken
	s.saved.id = state.IDToken
	s.saved.expires = state.ExpiresAt
	s.saved.lastAuth = state.LastAuthAt
	return nil
}

func (s *fieldCopyingStore) Load() (pkceflow.TokenState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pkceflow.TokenState{
		AccessToken:  s.saved.access,
		RefreshToken: s.saved.refresh,
		IDToken:      s.saved.id,
		ExpiresAt:    s.saved.expires,
		LastAuthAt:   s.saved.lastAuth,
	}, nil
}

func (s *fieldCopyingStore) Delete() error { return nil }

// forgetfulStore accepts every Save and loads nothing, like a store whose
// serialized state turned out unreadable.
type forgetfulStore struct{}

func (forgetfulStore) Save(pkceflow.TokenState) error { //nolint:gocritic // hugeParam: interface requires value parameter
	return nil
}

func (forgetfulStore) Load() (pkceflow.TokenState, error) {
	return pkceflow.TokenState{}, nil
}

func (forgetfulStore) Delete() error { return nil }

// relocatingStore returns every time in another location.
type relocatingStore struct {
	MemoryStore
}

func (s *relocatingStore) Load() (pkceflow.TokenState, error) {
	state, err := s.MemoryStore.Load()
	zone := time.FixedZone("UTC+3", 3*60*60)
	state.ExpiresAt = state.ExpiresAt.In(zone)
	state.LastAuthAt = state.LastAuthAt.In(zone)
	return state, err
}
