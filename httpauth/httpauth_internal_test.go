package httpauth

import (
	"testing"

	"github.com/looprig/secrets"
)

func TestConstructorsClearSecretBytesCopies(t *testing.T) {
	original := readSecretBytes
	t.Cleanup(func() { readSecretBytes = original })

	var copies [][]byte
	readSecretBytes = func(value secrets.Secret) []byte {
		bytes := value.Bytes()
		copies = append(copies, bytes)
		return bytes
	}

	secret, err := secrets.New([]byte("temporary-authority"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Header("X-Provider-Key", secret); err != nil {
		t.Fatal(err)
	}
	if _, err := Bearer(secret); err != nil {
		t.Fatal(err)
	}
	if len(copies) != 2 {
		t.Fatalf("Secret.Bytes() copies observed = %d, want 2", len(copies))
	}
	for i, copy := range copies {
		for j, value := range copy {
			if value != 0 {
				t.Fatalf("copy[%d][%d] = %d, want cleared byte", i, j, value)
			}
		}
	}
}
