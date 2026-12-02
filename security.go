package webtools

import (
	"net/http"

	"github.com/shoenig/lang"
)

// DefaultCSP is a strict, self-only Content-Security-Policy suitable for most
// applications. It permits nothing from any origin other than the application
// itself, and explicitly forbids inline script execution.
//
// Applications that need to load resources from additional origins (for
// example a CDN-hosted script) should construct their own policy and pass it
// to SetSecurityHeaders or middles.SecurityHTTP. The directive values below
// are safe to copy as a starting point.
const DefaultCSP = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self'; " +
	"style-src-attr 'unsafe-inline'; " +
	"img-src 'self'; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'none'; " +
	"object-src 'none'"

// SetSecurity applies a baseline of security response headers to w.
//
// The headers set are Content-Security-Policy, X-Content-Type-Options,
// X-Frame-Options, Referrer-Policy, Permissions-Policy,
// Cross-Origin-Opener-Policy, and Cross-Origin-Resource-Policy.
//
// Strict-Transport-Security is only set when secure is true, which should
// reflect whether the response is being served over HTTPS. It must not be
// set for plain HTTP responses (e.g. local development), where browsers will
// ignore it anyway and it risks pinning the wrong origin.
//
// When csp is empty, DefaultCSP is used.
func SetSecurity(w http.ResponseWriter, secure bool, csp string) {
	h := w.Header()

	if secure {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	h.Set("Content-Security-Policy", lang.Maybe(csp == "", DefaultCSP, csp))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}
