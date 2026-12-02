package webtools

import (
	"net/http/httptest"
	"testing"

	"github.com/shoenig/test/must"
)

func Test_SetSecurityHeaders_secure_defaultCSP(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	SetSecurity(w, true, "")

	h := w.Header()
	must.Eq(t, "max-age=31536000; includeSubDomains", h.Get("Strict-Transport-Security"))
	must.Eq(t, DefaultCSP, h.Get("Content-Security-Policy"))
	must.Eq(t, "nosniff", h.Get("X-Content-Type-Options"))
	must.Eq(t, "DENY", h.Get("X-Frame-Options"))
	must.Eq(t, "no-referrer", h.Get("Referrer-Policy"))
	must.Eq(t, "camera=(), microphone=(), geolocation=(), payment=(), usb=()", h.Get("Permissions-Policy"))
	must.Eq(t, "same-origin", h.Get("Cross-Origin-Opener-Policy"))
	must.Eq(t, "same-origin", h.Get("Cross-Origin-Resource-Policy"))
}

func Test_SetSecurityHeaders_insecure_omitsHSTS(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	SetSecurity(w, false, "")

	must.Eq(t, "", w.Header().Get("Strict-Transport-Security"))
	must.Eq(t, DefaultCSP, w.Header().Get("Content-Security-Policy"))
}

func Test_SetSecurityHeaders_customCSP(t *testing.T) {
	t.Parallel()

	const csp = "default-src 'self'; script-src 'self' https://cdn.example.com"

	w := httptest.NewRecorder()
	SetSecurity(w, true, csp)

	must.Eq(t, csp, w.Header().Get("Content-Security-Policy"))
}
