package oidctest

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
)

// CheckStoreRoundTrip reports whether store keeps every exported
// pkceflow.TokenState field, as pkceflow.TokenPersistence requires. It saves a
// TokenState with every field set to a distinct non-zero value, loads it back,
// and returns an error naming each field that came back different. Times are
// compared with time.Time.Equal, so a store may change their location or drop
// the monotonic reading.
//
// Fields are found by reflection, so fields added to TokenState in later
// versions are checked without changes to the caller. Run it in a test of a
// custom TokenPersistence implementation:
//
//	if err := oidctest.CheckStoreRoundTrip(store); err != nil {
//		t.Fatal(err)
//	}
//
// It replaces whatever store holds, and deletes the saved state again after a
// successful check, so give it a store set up for testing. The token values it
// saves are placeholders, not real credentials.
func CheckStoreRoundTrip(store pkceflow.TokenPersistence) error {
	want, err := filledTokenState()
	if err != nil {
		return err
	}
	if err := store.Save(want); err != nil {
		return fmt.Errorf("oidctest: round trip: Save: %w", err)
	}
	got, err := store.Load()
	if err != nil {
		return fmt.Errorf("oidctest: round trip: Load: %w", err)
	}
	if lost := differingFields(&want, &got); len(lost) > 0 {
		return fmt.Errorf(
			"oidctest: round trip: store did not keep TokenState fields: %s",
			strings.Join(lost, ", "),
		)
	}
	if err := store.Delete(); err != nil {
		return fmt.Errorf("oidctest: round trip: Delete: %w", err)
	}
	return nil
}

var roundTripTimeBase = time.Date(2031, time.March, 4, 5, 6, 7, 0, time.UTC)

// filledTokenState returns a TokenState with every exported field set to a
// value that differs from its zero value and from every other field's value.
func filledTokenState() (pkceflow.TokenState, error) {
	var state pkceflow.TokenState
	value := reflect.ValueOf(&state).Elem()
	stateType := value.Type()
	for i := range stateType.NumField() {
		field := stateType.Field(i)
		if !field.IsExported() {
			continue
		}
		target := value.Field(i)
		switch {
		case field.Type == reflect.TypeFor[time.Time]():
			// Whole seconds, a field apart, survive any common encoding.
			target.Set(reflect.ValueOf(
				roundTripTimeBase.Add(time.Duration(i+1) * time.Hour),
			))
		case field.Type.Kind() == reflect.String:
			target.SetString("oidctest-round-trip-" + field.Name)
		case field.Type.Kind() == reflect.Bool:
			target.SetBool(true)
		default:
			return pkceflow.TokenState{}, errors.New(
				"oidctest: round trip: no test value for TokenState field " +
					field.Name + " of type " + field.Type.String(),
			)
		}
	}
	return state, nil
}

// differingFields names the exported fields of got that differ from want.
func differingFields(want, got *pkceflow.TokenState) []string {
	wantValue := reflect.ValueOf(want).Elem()
	gotValue := reflect.ValueOf(got).Elem()
	stateType := wantValue.Type()
	var differing []string
	for i := range stateType.NumField() {
		field := stateType.Field(i)
		if !field.IsExported() {
			continue
		}
		wantField := wantValue.Field(i).Interface()
		gotField := gotValue.Field(i).Interface()
		if wantTime, ok := wantField.(time.Time); ok {
			if !wantTime.Equal(gotField.(time.Time)) {
				differing = append(differing, field.Name)
			}
			continue
		}
		if wantField != gotField {
			differing = append(differing, field.Name)
		}
	}
	return differing
}
