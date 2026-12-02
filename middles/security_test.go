package middles

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"cattlecloud.net/go/webtools"
	"cattlecloud.net/go/webtools/runtime"
	"github.com/shoenig/test/must"
)

func TestSecurityHTTP_ServeHTTP_local(t *testing.T) {
	t.Parallel()

	run := new(atomic.Bool)
	s := &SecurityHTTP{
		Environment: runtime.Setup(&runtime.Config{
			Environment: "local",
			Domain:      "example.com",
		}),
		H: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			run.Store(true)
		}),
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	s.ServeHTTP(w, r)

	must.True(t, run.Load())
	must.Eq(t, "", w.Header().Get("Strict-Transport-Security"))
	must.Eq(t, webtools.DefaultCSP, w.Header().Get("Content-Security-Policy"))
	must.Eq(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
}

func TestSecurityHTTP_ServeHTTP_production(t *testing.T) {
	t.Parallel()

	s := &SecurityHTTP{
		Environment: runtime.Setup(&runtime.Config{
			Environment: "production",
			Domain:      "example.com",
		}),
		H: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}),
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	s.ServeHTTP(w, r)

	must.Eq(t, "max-age=31536000; includeSubDomains", w.Header().Get("Strict-Transport-Security"))
	must.Eq(t, "DENY", w.Header().Get("X-Frame-Options"))
	must.Eq(t, "no-referrer", w.Header().Get("Referrer-Policy"))
	must.Eq(t, "same-origin", w.Header().Get("Cross-Origin-Opener-Policy"))
	must.Eq(t, "same-origin", w.Header().Get("Cross-Origin-Resource-Policy"))
}

func TestSecurityHTTP_ServeHTTP_customCSP(t *testing.T) {
	t.Parallel()

	const csp = "default-src 'self'; script-src 'self' https://cdn.example.com"

	s := &SecurityHTTP{
		Environment: runtime.Setup(&runtime.Config{
			Environment: "production",
			Domain:      "example.com",
		}),
		CSP: csp,
		H:   http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}),
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	s.ServeHTTP(w, r)

	must.Eq(t, csp, w.Header().Get("Content-Security-Policy"))
}
