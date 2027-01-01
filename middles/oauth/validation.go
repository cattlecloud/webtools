package oauth

import "github.com/shoenig/go-conceal"

// ValidationRequest is the input to a provider JWT validator.
type ValidationRequest struct {
	// Token is the encoded ID token to validate.
	Token string

	// Nonce is the expected nonce from the OAuth state created for this login.
	Nonce *conceal.Text
}
