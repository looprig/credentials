package credentials_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/httpauth"
	"github.com/looprig/secrets"
)

func TestReferenceIsStrictCanonicalAndSecretFree(t *testing.T) {
	ref, err := credentials.ParseReference("CREDENTIAL://OpenAI/Personal")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ref.String(), "credential://openai/personal"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
	if got, want := ref.Provider(), "openai"; got != want {
		t.Fatalf("Provider() = %q, want %q", got, want)
	}
	if got, want := ref.Name(), "personal"; got != want {
		t.Fatalf("Name() = %q, want %q", got, want)
	}
	encoded, err := ref.MarshalText()
	if err != nil || string(encoded) != ref.String() {
		t.Fatalf("MarshalText() = %q, %v", encoded, err)
	}
	var decoded credentials.Reference
	if err := decoded.UnmarshalText(encoded); err != nil || decoded != ref {
		t.Fatalf("UnmarshalText() = %#v, %v, want %#v", decoded, err, ref)
	}

	for _, raw := range []string{
		"",
		"https://openai/personal",
		"credential://openai/personal/token",
		"credential://openai/personal?token=secret",
		"credential://openai/personal#fragment",
		"credential://user@example.com/personal",
		"credential://openai/../personal",
		"credential://openai/personal\\secret",
		"credential://openai/sk-live-1234567890+/",
	} {
		if got, err := credentials.ParseReference(raw); err == nil || !got.IsZero() {
			t.Errorf("ParseReference(%q) = (%#v, %v), want zero and error", raw, got, err)
		}
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%d", "%q"} {
		got := fmt.Sprintf(format, ref)
		if strings.Contains(got, "token") || strings.Contains(got, "secret") {
			t.Errorf("format %q leaked unsafe content: %q", format, got)
		}
	}
	if got := ref.LogValue(); got.Kind() != slog.KindString || got.String() != ref.String() {
		t.Fatalf("LogValue() = %#v, want canonical string", got)
	}
}

func TestDescriptorValidatesAndCanonicalizesSafeIdentity(t *testing.T) {
	descriptor, err := credentials.NewDescriptor(
		"OpenAI", "Responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI,
		"https://issuer.example", "api://openai", " Personal ",
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := descriptor.Provider, "openai"; got != want {
		t.Fatalf("Provider = %q, want %q", got, want)
	}
	if got, want := descriptor.Transport, "responses"; got != want {
		t.Fatalf("Transport = %q, want %q", got, want)
	}
	if descriptor.Scheme != credentials.SchemeAPIKey || descriptor.Usage != credentials.UsageMeteredAPI {
		t.Fatalf("descriptor binding = %#v", descriptor)
	}
	if got, want := descriptor.Label, "Personal"; got != want {
		t.Fatalf("Label = %q, want %q", got, want)
	}
	if err := descriptor.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%d"} {
		got := fmt.Sprintf(format, descriptor)
		if strings.Contains(got, "token") || strings.Contains(got, "secret") {
			t.Errorf("format %q leaked unsafe content: %q", format, got)
		}
	}

	invalid := []credentials.Descriptor{
		{Provider: "", Transport: "responses", Scheme: credentials.SchemeAPIKey, Usage: credentials.UsageMeteredAPI},
		{Provider: "openai", Transport: "", Scheme: credentials.SchemeAPIKey, Usage: credentials.UsageMeteredAPI},
		{Provider: "openai", Transport: "responses", Scheme: credentials.Scheme("unknown"), Usage: credentials.UsageMeteredAPI},
		{Provider: "openai", Transport: "responses", Scheme: credentials.SchemeAPIKey, Usage: credentials.UsageClass("unknown")},
		{Provider: "openai", Transport: "responses", Scheme: credentials.SchemeAPIKey, Usage: credentials.UsageMeteredAPI, Issuer: "bad\nissuer"},
	}
	for _, value := range invalid {
		if err := value.Validate(); err == nil {
			t.Errorf("invalid descriptor %#v unexpectedly validated", value)
		}
	}
}

func TestAuthenticatedDescriptorRequiresExactAuthorityBindings(t *testing.T) {
	tests := []struct {
		name     string
		issuer   string
		audience string
	}{
		{name: "missing issuer", issuer: "", audience: "api://openai"},
		{name: "missing audience", issuer: "https://issuer.example", audience: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			descriptor, err := credentials.NewDescriptor(
				"openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI,
				tt.issuer, tt.audience, "",
			)
			if err == nil {
				t.Fatalf("NewDescriptor() = %#v, want missing authority error", descriptor)
			}
		})
	}

	for _, value := range []string{
		"https://issuer.example?token=secret",
		"https://issuer.example#fragment",
		"https://issuer.example/user@example",
		"https://issuer.example/with space",
		"https://issuer.example\\path",
		"https://issuer.example%ZZ",
	} {
		if descriptor, err := credentials.NewDescriptor(
			"openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI,
			value, "api://openai", "",
		); err == nil {
			t.Errorf("NewDescriptor(issuer=%q) = %#v, want bounded authority syntax error", value, descriptor)
		}
	}

	if descriptor, err := credentials.NewDescriptor(
		"local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "",
	); err != nil {
		t.Fatalf("NewDescriptor(none/local) = %v, want empty authority bindings accepted", err)
	} else if descriptor.Issuer != "" || descriptor.Audience != "" {
		t.Fatalf("none/local authority bindings = %#v, want empty", descriptor)
	}
	if descriptor, err := credentials.NewDescriptor(
		"local", "loopback", credentials.SchemeNone, credentials.UsageLocal,
		"https://issuer.example", "api://local", "",
	); err == nil {
		t.Fatalf("NewDescriptor(none/local with authority) = %#v, want explicit binding error", descriptor)
	}
	if descriptor, err := credentials.NewDescriptor(
		"local", "loopback", credentials.SchemeNone, credentials.UsageLocal, " ", "", "",
	); err == nil {
		t.Fatalf("NewDescriptor(none/local with whitespace issuer) = %#v, want explicit binding error", descriptor)
	}
}

func TestRecordRequiresReferenceProviderToMatchDescriptor(t *testing.T) {
	ref, err := credentials.ParseReference("credential://anthropic/personal")
	if err != nil {
		t.Fatal(err)
	}
	state, err := secrets.ParseReference("local://credentials/anthropic-personal")
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := credentials.NewDescriptor(
		"openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI,
		"https://issuer.example", "api://openai", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	record := credentials.Record{
		Schema: credentials.RecordSchemaV1, Reference: ref, Descriptor: descriptor, State: state,
	}
	if err := record.Validate(); err == nil || !errors.Is(err, credentials.ErrInvalidRecord) {
		t.Fatalf("Record.Validate() = %v, want invalid-record provider mismatch", err)
	}
}

func TestGenerationAndFailureAreBoundedComparableValues(t *testing.T) {
	first, err := credentials.NewGeneration("generation-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := credentials.NewGeneration("generation-1")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || first.IsZero() || !first.Valid() {
		t.Fatalf("generation equality/validity = %#v %#v", first, second)
	}
	for _, raw := range []string{"", "bad\nvalue", strings.Repeat("g", credentials.MaxGenerationLength+1)} {
		if got, err := credentials.NewGeneration(raw); err == nil || !got.IsZero() {
			t.Errorf("NewGeneration(%q) = (%#v, %v), want zero/error", raw, got, err)
		}
	}
	for _, class := range []credentials.Failure{
		credentials.FailureAuthRejected,
		credentials.FailureAuthExpired,
		credentials.FailureAuthRevoked,
	} {
		failure, err := credentials.NewFailure(class)
		if err != nil || failure != class || !failure.Valid() {
			t.Fatalf("NewFailure(%q) = (%q, %v)", class, failure, err)
		}
	}
	if got, err := credentials.NewFailure(credentials.Failure("provider body: token")); err == nil || !got.IsZero() {
		t.Fatalf("unsafe failure = (%q, %v), want zero/error", got, err)
	}
}

func TestGenerationUsesPrivateComparableRepresentationAndTextRoundTrip(t *testing.T) {
	generation, err := credentials.NewGeneration("generation-1")
	if err != nil {
		t.Fatal(err)
	}
	typeOfGeneration := reflect.TypeOf(generation)
	if typeOfGeneration.Kind() != reflect.Struct {
		t.Fatalf("Generation kind = %v, want private-field struct", typeOfGeneration.Kind())
	}
	field, ok := typeOfGeneration.FieldByName("value")
	if !ok || field.PkgPath == "" {
		t.Fatalf("Generation value field = %#v, want unexported representation", field)
	}
	encoded, err := generation.MarshalText()
	if err != nil || string(encoded) != "generation-1" {
		t.Fatalf("Generation.MarshalText() = %q, %v", encoded, err)
	}
	var decoded credentials.Generation
	if err := decoded.UnmarshalText(encoded); err != nil || decoded != generation {
		t.Fatalf("Generation.UnmarshalText() = %#v, %v, want %#v", decoded, err, generation)
	}
	if decoded.String() != "generation-1" || !decoded.Valid() || decoded.IsZero() {
		t.Fatalf("decoded generation representation = %#v", decoded)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%d", "%q"} {
		if got, want := fmt.Sprintf(format, generation), "generation-1"; got != want {
			t.Errorf("Generation format %q = %q, want %q", format, got, want)
		}
	}
	if got := generation.LogValue(); got.Kind() != slog.KindString || got.String() != "generation-1" {
		t.Fatalf("Generation.LogValue() = %#v, want safe generation text", got)
	}
}

func TestNoneSourceReturnsImmutableUnauthenticatedLease(t *testing.T) {
	descriptor, err := credentials.NewDescriptor("local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "Local")
	if err != nil {
		t.Fatal(err)
	}
	source, err := credentials.NewNoneSource(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if !source.Reference().IsZero() || source.Descriptor() != descriptor {
		t.Fatalf("source identity = %q %#v", source.Reference(), source.Descriptor())
	}
	lease, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if lease.ExpiresAt() != (time.Time{}) || lease.Authorizer() == nil {
		t.Fatalf("lease expiry/authorizer = %v %#v", lease.ExpiresAt(), lease.Authorizer())
	}
	if lease.Descriptor() != descriptor {
		t.Fatalf("lease descriptor = %#v, want %#v", lease.Descriptor(), descriptor)
	}
	if lease.Generation().IsZero() {
		t.Fatal("none lease must carry a comparable generation")
	}
	mutated := lease.Descriptor()
	mutated.Label = "mutated"
	if source.Descriptor().Label == mutated.Label || lease.Descriptor().Label == mutated.Label {
		t.Fatal("lease/source descriptor was mutable through returned value")
	}
	stale, err := credentials.NewGeneration("stale")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Invalidate(context.Background(), stale, credentials.FailureAuthExpired); err != nil {
		t.Fatalf("stale Invalidate() = %v", err)
	}
	next, err := source.Acquire(context.Background())
	if err != nil || next.Generation() != lease.Generation() {
		t.Fatalf("Acquire after stale invalidation = (%#v, %v)", next, err)
	}
	if got := next.Authorizer(); got != httpauth.None() {
		t.Fatal("none source did not return the None authorizer")
	}
}

func TestNoneSourceCloseIsIdempotentAndRejectsAcquisition(t *testing.T) {
	descriptor, err := credentials.NewDescriptor("local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	source, err := credentials.NewNoneSource(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	const callers = 64
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := source.Close(); err != nil {
				t.Errorf("Close() = %v", err)
			}
		}()
	}
	wg.Wait()
	if _, err := source.Acquire(context.Background()); err == nil || !errors.Is(err, credentials.ErrSourceClosed) {
		t.Fatalf("Acquire after Close() = %v, want ErrSourceClosed", err)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("second Close() = %v", err)
	}
}

func TestSourcePreservesCancellationAndDeadlineKinds(t *testing.T) {
	descriptor, err := credentials.NewDescriptor("local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	source, err := credentials.NewNoneSource(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Acquire(canceled); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled Acquire() = %v, want cancellation kind", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := source.Acquire(deadline); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline Acquire() = %v, want deadline kind", err)
	}
}

func TestCredentialErrorsUseSafeFormatting(t *testing.T) {
	_, err := credentials.ParseReference("credential://attacker/secret?token=top-secret")
	if err == nil {
		t.Fatal("invalid reference unexpectedly accepted")
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%d", "%q"} {
		got := fmt.Sprintf(format, err)
		if strings.Contains(got, "top-secret") || strings.Contains(got, "attacker") {
			t.Errorf("error format %q leaked input: %q", format, got)
		}
	}
	var output strings.Builder
	slog.New(slog.NewTextHandler(&output, nil)).Error("credential error", "error", err)
	if strings.Contains(output.String(), "top-secret") || strings.Contains(output.String(), "attacker") {
		t.Fatalf("slog leaked invalid input: %q", output.String())
	}
}
