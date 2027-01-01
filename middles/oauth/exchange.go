package oauth

import (
	"errors"
	"net/http"

	"cattlecloud.net/go/forms"
)

func ParseIDP(r *http.Request) string {
	var idp string
	forms.MustParse(r, forms.Schema{"idp": forms.String(&idp)})
	return idp
}

func ParseCodeState(r *http.Request) (string, string, error) {
	var (
		code  string
		state string
		fail  string
	)

	if err := forms.Parse(r, forms.Schema{
		"code":  forms.String(&code),
		"state": forms.String(&state),
		"error": forms.StringOr(&fail, ""),
	}); err != nil {
		return "", "", err
	}

	if fail == "" {
		return code, state, nil
	}

	return "", "", errors.New(fail)
}
