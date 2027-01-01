package oauth

import (
	"errors"
	"net/http"

	"cattlecloud.net/go/forms"
)

// IDP identifies a supported OAuth identity provider.
type IDP string

const (
	IDPApple  IDP = "apple"
	IDPGoogle IDP = "google"
)

var (
	// ErrUnknownIDP indicates the requested identity provider is not supported.
	ErrUnknownIDP = errors.New("oauth: unknown identity provider")

	// ErrAccessDenied indicates the user denied the authorization request.
	ErrAccessDenied = errors.New("oauth: authorization denied")

	// ErrProviderError indicates the provider returned an authorization error.
	ErrProviderError = errors.New("oauth: provider returned an error")
)

// ParseIDP extracts and validates the requested identity provider from r.
func ParseIDP(r *http.Request) (IDP, error) {
	var idp string
	if err := forms.Parse(r, forms.Schema{
		"idp": forms.String(&idp),
	}); err != nil {
		return "", err
	}

	switch IDP(idp) {
	case IDPApple, IDPGoogle:
		return IDP(idp), nil
	default:
		return "", ErrUnknownIDP
	}
}

// ParseCodeState extracts the authorization code and state from an OAuth
// callback request. If the provider returned an authorization error, it
// returns ErrAccessDenied or a generic ErrProviderError without reflecting
// untrusted provider text.
func ParseCodeState(r *http.Request) (string, string, error) {
	var (
		code  string
		state string
		fail  string
	)

	if err := forms.Parse(r, forms.Schema{
		"code":  forms.StringOr(&code, ""),
		"state": forms.StringOr(&state, ""),
		"error": forms.StringOr(&fail, ""),
	}); err != nil {
		return "", "", err
	}

	if fail != "" {
		if fail == "access_denied" {
			return "", "", ErrAccessDenied
		}
		return "", "", ErrProviderError
	}

	if code == "" {
		return "", "", errors.New("oauth: missing authorization code")
	}
	if state == "" {
		return "", "", errors.New("oauth: missing state")
	}

	return code, state, nil
}
