package middles

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"cattlecloud.net/go/webtools/ratelimit"
	"github.com/shoenig/test/must"
)

func TestRateLimitHTTP_Allows(t *testing.T) {
	t.Parallel()

	run := new(atomic.Bool)
	rl := &RateLimitHTTP{
		Limiter: ratelimit.New(ratelimit.WithLimit(1), ratelimit.WithWindow(time.Hour)),
		H: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			run.Store(true)
		}),
	}

	w := httptest.NewRecorder()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.7:1234"
	rl.ServeHTTP(w, r)

	must.Eq(t, 200, w.Code)
	must.True(t, run.Load())
}

func TestRateLimitHTTP_DefaultReject(t *testing.T) {
	t.Parallel()

	run := new(atomic.Bool)
	rl := &RateLimitHTTP{
		Limiter: ratelimit.New(ratelimit.WithLimit(1), ratelimit.WithWindow(time.Hour)),
		H: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			run.Store(true)
		}),
	}

	// first request consumes the single allowed attempt
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.7:1234"
	rl.ServeHTTP(httptest.NewRecorder(), r)

	// second request is rejected
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, r)

	must.Eq(t, http.StatusTooManyRequests, w.Code)
	must.Eq(t, "3600", w.Header().Get("Retry-After"))
	must.Eq(t, "too many requests", w.Body.String())
	must.True(t, run.Load())
}

func TestRateLimitHTTP_CustomReject(t *testing.T) {
	t.Parallel()

	run := new(atomic.Bool)
	rejected := new(atomic.Bool)
	rl := &RateLimitHTTP{
		Limiter: ratelimit.New(ratelimit.WithLimit(1), ratelimit.WithWindow(time.Hour)),
		Reject: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			rejected.Store(true)
			w.WriteHeader(http.StatusTeapot)
		}),
		H: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			run.Store(true)
		}),
	}

	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.7:1234"

	rl.ServeHTTP(httptest.NewRecorder(), r)
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, r)

	must.Eq(t, http.StatusTeapot, w.Code)
	must.True(t, rejected.Load())
	must.True(t, run.Load())
}

func TestRateLimitHTTP_CustomKey(t *testing.T) {
	t.Parallel()

	rl := &RateLimitHTTP{
		Limiter: ratelimit.New(ratelimit.WithLimit(1), ratelimit.WithWindow(time.Hour)),
		Key:     func(r *http.Request) string { return r.URL.Path },
		H:       http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}),
	}

	// same RemoteAddr but distinct keys; each is allowed once
	mk := func(path string) *http.Request {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.RemoteAddr = "203.0.113.7:1234"
		return r
	}

	rl.ServeHTTP(httptest.NewRecorder(), mk("/one"))
	rl.ServeHTTP(httptest.NewRecorder(), mk("/two"))

	// a second request to /one is now over its independent limit
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, mk("/one"))
	must.Eq(t, http.StatusTooManyRequests, w.Code)
}

func TestRateLimitHTTP_DefaultKeyIP(t *testing.T) {
	t.Parallel()

	rl := &RateLimitHTTP{
		Limiter: ratelimit.New(ratelimit.WithLimit(1), ratelimit.WithWindow(time.Hour)),
		H:       http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}),
	}

	mk := func(ip string) *http.Request {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = ip + ":1234"
		return r
	}

	// distinct IPs are independent
	rl.ServeHTTP(httptest.NewRecorder(), mk("203.0.113.7"))
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, mk("203.0.113.8"))
	must.Eq(t, 200, w.Code)
}
