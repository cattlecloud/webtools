package middles

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"cattlecloud.net/go/webtools"
	"cattlecloud.net/go/webtools/ratelimit"
)

// RateLimitHTTP is a middleware that enforces a fixed-window rate limit on the
// requests it serves, keyed per request.
//
// By default the key is the originating client IP address, resolved via
// webtools.Origins. Set Key to a custom function to derive a different key,
// for example an authenticated user identifier.
//
// When a request exceeds the limit it is not passed to H. By default the
// middleware responds with HTTP 429 Too Many Requests, a Retry-After header
// set to the limiter window, and a plain text body. Set Reject to a custom
// handler to control that response instead.
type RateLimitHTTP struct {
	Limiter *ratelimit.Limiter
	Key     func(*http.Request) string
	Reject  http.Handler
	H       http.Handler
}

func (rl *RateLimitHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := webtools.Origins(r).From()
	if rl.Key != nil {
		key = rl.Key(r)
	}

	if rl.Limiter.Allow(key) {
		rl.H.ServeHTTP(w, r)
		return
	}

	if rl.Reject != nil {
		rl.Reject.ServeHTTP(w, r)
		return
	}

	reject(w, rl.Limiter.Window())
}

func reject(w http.ResponseWriter, window time.Duration) {
	webtools.SetContentType(w, webtools.ContentTypeText)
	w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, "too many requests")
}
