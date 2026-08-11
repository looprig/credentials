package referencesexample_test

import (
	"fmt"

	"github.com/looprig/credentials"
	"github.com/looprig/secrets"
)

func Example_safeReferences() {
	credential, err := credentials.ParseReference("CREDENTIAL://OpenAI/Production")
	if err != nil {
		panic(err)
	}
	state, err := secrets.ParseReference("local://credentials/openai-production")
	if err != nil {
		panic(err)
	}

	// References identify authority and secret state without containing either
	// secret value. They are therefore safe to select, compare, and log.
	fmt.Println("credential:", credential)
	fmt.Printf("provider=%s name=%s\n", credential.Provider(), credential.Name())
	fmt.Println("state reference:", state)

	// Output:
	// credential: credential://openai/production
	// provider=openai name=production
	// state reference: local://credentials/openai-production
}
