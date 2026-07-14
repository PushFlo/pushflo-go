// Command keygen generates key material for the encrypted envelope layer.
//
// It prints two directions of keys:
//   - cloud → executor (jobs): executor recipient keys + cloud signing keys
//   - executor → cloud (results): cloud recipient keys + executor signing keys
//
// Distribute so that each side holds only what it needs; no secret is ever
// shared with PushFlo.
package main

import (
	"fmt"

	"github.com/PushFlo/pushflo-go/envelope"
)

func main() {
	// Direction 1: cloud seals jobs to the executor and signs them.
	execRecipient, _ := envelope.GenerateRecipientKeyPair()
	cloudSigner, _ := envelope.GenerateSigningKeyPair()

	// Direction 2: executor seals results to the cloud and signs them.
	cloudRecipient, _ := envelope.GenerateRecipientKeyPair()
	execSigner, _ := envelope.GenerateSigningKeyPair()

	fmt.Println("############################################################")
	fmt.Println("# EXECUTOR host env (keep the *_PRIVATE values secret)")
	fmt.Println("############################################################")
	fmt.Println("RECIPIENT_PUBLIC =", envelope.EncodePublicKey(execRecipient.Public))
	fmt.Println("RECIPIENT_PRIVATE =", envelope.EncodePrivateKey(execRecipient.Private))
	fmt.Println("SIGNER_PUBLIC =", envelope.EncodeSigningPublic(cloudSigner.Public))
	fmt.Println("# result return path:")
	fmt.Println("CLOUD_PUBLIC =", envelope.EncodePublicKey(cloudRecipient.Public))
	fmt.Println("EXECUTOR_SIGN_PRIVATE =", envelope.EncodeSigningPrivate(execSigner.Private))
	fmt.Println()

	fmt.Println("############################################################")
	fmt.Println("# CLOUD control-plane env (keep the *_PRIVATE values secret)")
	fmt.Println("############################################################")
	fmt.Println("EXECUTOR_RECIPIENT_PUBLIC =", envelope.EncodePublicKey(execRecipient.Public))
	fmt.Println("SIGNER_PRIVATE =", envelope.EncodeSigningPrivate(cloudSigner.Private))
	fmt.Println("# result return path:")
	fmt.Println("CLOUD_RECIPIENT_PRIVATE =", envelope.EncodePrivateKey(cloudRecipient.Private))
	fmt.Println("EXECUTOR_SIGN_PUBLIC =", envelope.EncodeSigningPublic(execSigner.Public))
}
