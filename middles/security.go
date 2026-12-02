package middles

import (
	"net/http"

	"cattlecloud.net/go/webtools"
	"cattlecloud.net/go/webtools/runtime"
)

// SecurityHTTP is a middleware that applies a baseline of security response
// headers to every response it serves, including Content-Security-Policy,
// X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
// Permissions-Policy, Cross-Origin-Opener-Policy, and
// Cross-Origin-Resource-Policy.
//
// Strict-Transport-Security is only applied when the environment is not local,
// since it must never be set for plain HTTP responses.
//
// When CSP is empty, webtools.DefaultCSP is used. Applications that need to
// allow additional origins (for example a CDN-hosted script) should set CSP to
// their own policy.
type SecurityHTTP struct {
	Environment runtime.Environment
	CSP         string
	H           http.Handler
}

func (s *SecurityHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	webtools.SetSecurity(w, s.Environment.NonLocal(), s.CSP)
	s.H.ServeHTTP(w, r)
}
