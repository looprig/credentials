package httpauth_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/looprig/credentials/httpauth"
	"github.com/looprig/secrets"
)

func mustSecret(t *testing.T, value string) secrets.Secret {
	t.Helper()
	secret, err := secrets.New([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestBearerReplacesAuthorizationHeader(t *testing.T) {
	authorizer, err := httpauth.Bearer(mustSecret(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://provider.invalid/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer stale")
	req.Header["authorization"] = []string{"Bearer older"}
	if err := authorizer.Authorize(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got, want := req.Header.Values("Authorization"), []string{"Bearer current"}; !equalStrings(got, want) {
		t.Fatalf("Authorization values = %#v, want %#v", got, want)
	}
	for key, values := range req.Header {
		if strings.EqualFold(key, "Authorization") && !equalStrings(values, []string{"Bearer current"}) {
			t.Fatalf("stale authorization key %q remained: %#v", key, values)
		}
	}
}

func TestHeaderUsesSetAndReplacesStaleValues(t *testing.T) {
	authorizer, err := httpauth.Header("X-Provider-Key", mustSecret(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://provider.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("X-Provider-Key", "stale")
	req.Header.Add("x-provider-key", "older")
	if err := authorizer.Authorize(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got, want := req.Header.Values("X-Provider-Key"), []string{"current"}; !equalStrings(got, want) {
		t.Fatalf("header values = %#v, want %#v", got, want)
	}
}

func TestAuthorizerConstructorsRejectUnsafeInputs(t *testing.T) {
	zero := secrets.Secret{}
	for _, name := range []string{"", "Bad Header", "X\nBad", ":method", "X\x00Bad"} {
		if authorizer, err := httpauth.Header(name, mustSecret(t, "value")); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrInvalidHeaderName) {
			t.Errorf("Header(%q) = (%#v, %v), want invalid name", name, authorizer, err)
		}
	}
	if authorizer, err := httpauth.Header("X-Provider-Key", zero); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrZeroSecret) {
		t.Fatalf("Header(zero) = (%#v, %v), want zero-secret error", authorizer, err)
	}
	if authorizer, err := httpauth.Bearer(zero); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrZeroSecret) {
		t.Fatalf("Bearer(zero) = (%#v, %v), want zero-secret error", authorizer, err)
	}
	unsafe, err := secrets.New([]byte("line\nbreak"))
	if err != nil {
		t.Fatal(err)
	}
	if authorizer, err := httpauth.Bearer(unsafe); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrInvalidHeaderValue) {
		t.Fatalf("Bearer(unsafe) = (%#v, %v), want invalid value error", authorizer, err)
	}
}

func TestHeaderValueRejectsHTTPControlsButAllowsHTABAndObsText(t *testing.T) {
	for value := 0; value < 0x20; value++ {
		if value == '\t' {
			continue
		}
		secret := mustSecretBytes(t, []byte{'p', byte(value), 'q'})
		if authorizer, err := httpauth.Header("X-Provider-Key", secret); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrInvalidHeaderValue) {
			t.Errorf("Header(control %#x) = (%#v, %v), want invalid value", value, authorizer, err)
		}
	}
	for _, value := range [][]byte{{'p', 0x7f, 'q'}, {'p', '\r', 'q'}, {'p', '\n', 'q'}} {
		secret := mustSecretBytes(t, value)
		if authorizer, err := httpauth.Header("X-Provider-Key", secret); err == nil || authorizer != nil || !errors.Is(err, httpauth.ErrInvalidHeaderValue) {
			t.Errorf("Header(%#v) = (%#v, %v), want invalid value", value, authorizer, err)
		}
	}
	obsText := mustSecretBytes(t, []byte{'p', 0x80, 0xff, 'q'})
	if authorizer, err := httpauth.Header("X-Provider-Key", obsText); err != nil || authorizer == nil {
		t.Fatalf("Header(obs-text) = (%#v, %v), want accepted", authorizer, err)
	}
	if authorizer, err := httpauth.Header("X-Provider-Key", mustSecretBytes(t, []byte{'p', '\t', 'q'})); err != nil || authorizer == nil {
		t.Fatalf("Header(HTAB) = (%#v, %v), want accepted", authorizer, err)
	}
}

func TestAuthorizersRejectNilRequestsAndNoneIsSafe(t *testing.T) {
	for _, authorizer := range []httpauth.Authorizer{httpauth.None()} {
		if err := authorizer.Authorize(context.Background(), nil); err == nil || !errors.Is(err, httpauth.ErrNilRequest) {
			t.Errorf("None.Authorize(nil) = %v, want ErrNilRequest", err)
		}
	}
	bearer, err := httpauth.Bearer(mustSecret(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bearer.Authorize(context.Background(), nil); err == nil || !errors.Is(err, httpauth.ErrNilRequest) {
		t.Fatalf("Bearer.Authorize(nil) = %v, want ErrNilRequest", err)
	}
	req := &http.Request{}
	if err := httpauth.None().Authorize(context.Background(), req); err != nil {
		t.Fatalf("None.Authorize(empty request) = %v", err)
	}
}

func TestAuthorizerPreservesCancellationAndDeadlineKinds(t *testing.T) {
	authorizer, err := httpauth.Bearer(mustSecret(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	err = authorizer.Authorize(canceled, req)
	if err == nil || !errors.Is(err, httpauth.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled Authorize() = %v, want cancellation kind", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	err = authorizer.Authorize(deadline, req)
	if err == nil || !errors.Is(err, httpauth.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline Authorize() = %v, want deadline kind", err)
	}
}

func TestAuthorizerCopiesSecretAndFormatsSafely(t *testing.T) {
	input := []byte("current")
	secret, err := secrets.New(input)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := httpauth.Bearer(secret)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	req, err := http.NewRequest(http.MethodGet, "https://provider.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizer.Authorize(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer current" {
		t.Fatalf("Authorization = %q, want copied secret", got)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%d", "%q"} {
		got := fmt.Sprintf(format, authorizer)
		if strings.Contains(got, "current") {
			t.Errorf("format %q leaked secret: %q", format, got)
		}
	}
	var output bytes.Buffer
	slog.New(slog.NewTextHandler(&output, nil)).Info("auth", "authorizer", authorizer)
	if strings.Contains(output.String(), "current") {
		t.Fatalf("slog leaked secret: %q", output.String())
	}
}

func TestAuthorizerIsSafeForConcurrentFreshRequests(t *testing.T) {
	authorizer, err := httpauth.Bearer(mustSecret(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	const callers = 32
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, "https://provider.invalid", nil)
			if err != nil {
				t.Errorf("NewRequest() = %v", err)
				return
			}
			if err := authorizer.Authorize(context.Background(), req); err != nil {
				t.Errorf("Authorize() = %v", err)
				return
			}
			if got := req.Header.Get("Authorization"); got != "Bearer current" {
				t.Errorf("Authorization = %q", got)
			}
		}()
	}
	wg.Wait()
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func mustSecretBytes(t *testing.T, value []byte) secrets.Secret {
	t.Helper()
	secret, err := secrets.New(value)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}
