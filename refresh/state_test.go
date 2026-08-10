package refresh_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/refresh"
	"github.com/looprig/secrets"
)

func TestStateEncodingIsStrictAndOmitsMemoryOnlyAccessToken(t *testing.T) {
	generation, _ := credentials.NewGeneration("generation-1")
	refreshToken, _ := secrets.New([]byte("refresh-secret"))
	accessToken, _ := secrets.New([]byte("access-secret"))
	state := refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, AccessToken: accessToken, ExpiresAt: time.Unix(10, 0).UTC()}
	value, err := refresh.EncodeState(state)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(value.Bytes()); strings.Contains(got, "access-secret") || strings.Contains(got, "refresh-secret") {
		t.Fatalf("state payload leaked plaintext token: %q", got)
	}
	decoded, err := refresh.DecodeState(value)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.AccessToken.IsZero() || decoded.Generation != generation {
		t.Fatalf("decoded state = %#v, want memory-only access token", decoded)
	}

	for _, raw := range []string{
		`{"schema":1,"generation":"generation-1","refresh_token":"cmVmcmVzaC1zZWNyZXQ","unknown":true}`,
		`{"schema":1,"generation":"generation-1","refresh_token":"cmVmcmVzaC1zZWNyZXQ","refresh_token":"cmVmcmVzaC1zZWNyZXQ"}`,
		`{"schema":1,"generation":"generation-1","refresh_token":"cmVmcmVzaC1zZWNyZXQ"}{}`,
	} {
		rawSecret, _ := secrets.New([]byte(raw))
		if _, err := refresh.DecodeState(rawSecret); err == nil || !errors.Is(err, refresh.ErrInvalidState) {
			t.Fatalf("DecodeState(%q) = %v, want strict invalid state", raw, err)
		}
	}
}

func TestRefreshErrorsRedactProviderMaterial(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://provider/redaction")
	generation, _ := credentials.NewGeneration("generation-1")
	err := &refresh.AmbiguousRotationError{Reference: ref, Generation: generation}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		got := fmt.Sprintf(format, err)
		if strings.Contains(got, "refresh-secret") || strings.Contains(got, "access-secret") {
			t.Fatalf("format %q leaked secret: %q", format, got)
		}
	}
}
