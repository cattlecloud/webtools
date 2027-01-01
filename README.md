# webtools

[![Go Reference](https://pkg.go.dev/badge/cattlecloud.net/go/webtools.svg)](https://pkg.go.dev/cattlecloud.net/go/webtools)
[![License](https://img.shields.io/github/license/cattlecloud/webtools?color=7C00D8&style=flat-square&label=License)](https://github.com/cattlecloud/webtools/blob/main/LICENSE)
[![Build](https://img.shields.io/github/actions/workflow/status/cattlecloud/webtools/ci.yaml?style=flat-square&color=0FAA07&label=Tests)](https://github.com/cattlecloud/webtools/actions/workflows/ci.yaml)

Package webtools is a collection of helper functions, types, and abstractions
for building standalone websites. In particular, sites that make use of oauth
based sessions for user identity and authentication.

### Getting Started

The `webtools` packages can be added to a Go project with `go get`.

```shell
go get cattlecloud.net/go/webtools@latest
```

```go
import "cattlecloud.net/go/webtools"
```

### Package Contents

#### package webtools

For setting common headers with correct values on `http.ResponseWriter` objects,
including:

- `Content-Type`

```go
webtools.SetContentType(w, webtools.ContentTypeRSS)
```

- `Content-Disposition`

```go
webtools.SetAttachment(w, "note.txt")
```

- `X-Robots-Tag`

```go
webtools.SetRobotsTag(w, webtools.RobotsYesIndex)
```

- `Cache-Control`

```go
webtools.SetCacheControl(w, 24 * time.Hour)
```

```go
webtools.DisableCacheControl(w)
```

- `Authorization`

```go
webtools.SetBasicAuth(w, "admin", "passw0rd")
```

- Content Security Policy
  - `Content-Security-Policy`
  - `Strict-Transport-Security`
  - `X-Content-Type-Options`
  - `X-Frame-Options`
  - `Referrer-Policy`
  - `Permissions-Policy`
  - `Cross-Origin-Opener-Policy`
  - `Cross-Origin-Resource-Policy`

```go
webtools.SetSecurity(w, secure, webtools.DefaultCSP)
```

Passing an empty `csp` uses `webtools.DefaultCSP`, a strict self-only policy.
The `secure` argument controls `Strict-Transport-Security`, which must not be
set for plain HTTP responses.

Build a custom policy from `DefaultCSP` without copying it using `BuildCSP`,
which applies each option in order:

```go
csp := webtools.BuildCSP(
    webtools.WithScriptSrc("https://cdn.example.com"),
    webtools.WithConnectSrc("https://api.example.com"),
)
```

The `With*` options append to their source-list directive, retaining the
default `'self'` source. Use `WithCSP` to replace the policy outright.

To permit inline styles (a `<style>` block or `style="..."` attribute), append
`'unsafe-inline'` to the `style-src` directive:

```go
csp := webtools.BuildCSP(
    webtools.WithStyleSrc("'unsafe-inline'"),
)
```

Inline CSS cannot execute code, and `default-src 'self'` still prevents CSS
from loading cross-origin resources, so this is a modest trade-off for
applications that rely on inline styling.

##### sanitize a url

Use `Sanitize` to remove known trackers from URL parameters.

```go
u := webtools.Sanitize("https://example.org?utm_source=abc123&page=1")
// utm_source=abc123 is removed from the url
```

Also helps with crafting `net/url.URL` values with correctly encoded URL
paramter values.

##### creating a url

```go
u := webtools.CreateURL("example.org", "/some/path", map[string]string{
    "token": "abc123",
    "page":  "2",
})
```

There is also the `Origins` convenience function for parsing the user-agent
of an `http.Request` and creating a struct of interesting values regarding the
request.

```go
ua := webtools.Origins(r)

fmt.Println(ua.String()) # e.g. curl/unknown
fmt.Println(ua.Anchor()) # e.g. example.org/path/to/page
fmt.Println(ua.From())   # e.g. 10.0.0.1
```

##### Origin headers

The `From()` method returns the originating client IP. The address is
parsed from HTTP headers at construction time (`Origins()`) using the
following precedence:

1. `Forwarded` (RFC 7239) — the leftmost usable `for=` parameter. Surrounding
   double-quotes are stripped, and any port is stripped. Redacted tokens
   (`unknown`, `_hidden`, and any value beginning with `_`) are treated as
   missing and cause a fall-through.
2. `X-Forwarded-For` — the leftmost comma-separated entry with any port
   stripped.
3. `X-Real-IP` — common nginx convention, with any port stripped.
4. `RemoteAddr` — the host portion of the TCP source address, via
   `net.SplitHostPort`.

Regardless of which source produced the value:

- Ports are always stripped (IPv4 `:port`, bracketed IPv6 `[::1]:port`,
  bare hostnames `:port`).
- The leftmost entry is always returned. Each proxy along the chain appends
  to the right, so the leftmost value is the one nearest the originating
  client.
- Redacted `Forwarded` tokens (`for=unknown`, `for=_hidden`) are silently
  dropped so callers transparently fall back to the next source rather
  than logging an opaque placeholder.

In all three header layouts below `From()` returns the same value for the
same originating client:

```go
// 1. RFC 7239 Forwarded header
r.Header.Set("Forwarded", "for=192.0.2.43;proto=https")
// From() -> 192.0.2.43

// 2. Legacy X-Forwarded-For (most common in practice)
r.Header.Set("X-Forwarded-For", "192.0.2.43, 10.0.0.5, proxy.example.com")
// From() -> 192.0.2.43   (leftmost = originating client)

// 3. nginx-style X-Real-IP, or nothing at all
r.Header.Set("X-Real-IP", "192.0.2.43")
// From() -> 192.0.2.43
```

#### package webtools/htmx

Provides utilities for building HTMX-compatible responses. The package includes an `Interface` for rendering HTMX responses, along with support for plain text, raw HTML, and templated content.

##### Response interfaces

```go
type Interface interface {
    Write(io.Writer) error
}
```

##### Rendering responses

```go
htmx.Write(
    w, // any io.Writer; typically http.ResponseWriter
    htmx.Text{Content: "Hello, World!"},
)
```

##### Using templates

```go
//go:embed templates/*
var templates embed.FS

tmplFS := htmx.FS(templates, "templates")

http.HandleFunc("GET /partial", func(w http.ResponseWriter, r *http.Request) {
    htmx.Write(w, &htmx.Template{
        FS:       tmplFS,
        Filename: "button.html",
        Fields:   data,
    })
})
```

##### Inline templates with Component

Use `Component` for rendering raw HTML templates defined inline:

```go
html := `<button hx-post="/click">{{ .Count }} clicks</button>`

htmx.Write(w, &htmx.Component{
    HTML:   html,
    Fields: struct{ Count int }{Count: 42},
})
```

##### Client-side redirects

Use `SetRedirect` instead of `http.Redirect` when handling HTMX requests to perform a client-side redirect:

```go
func handler(w http.ResponseWriter, r *http.Request) {
    htmx.SetRedirect(w, "/new-page")
}
```

##### Preventing swap

Use `SetNoSwap` to keep existing content in place after a HTMX transition. Useful for setting error messages on forms:

```go
func errorHandler(w http.ResponseWriter, err error) {
    htmx.SetNoSwap(w)
    htmx.Write(w, htmx.Text{Content: err.Error()})
}
```

##### Disabling indicator style injection

By default htmx injects a small inline `<style>` block to style request
indicators. Under a strict Content Security Policy (`style-src 'self'` without
`'unsafe-inline'`) this injection is blocked. If you don't use `htmx-indicator`,
disable it with a config meta tag in the page `<head>`:

```html
<meta name="htmx-config" content='{"includeIndicatorStyles":false}'>
```

Place it before the htmx `<script>` tag. If you do use indicators, include the
CSS that htmx would otherwise inject in your own stylesheet instead:

```css
.htmx-indicator {
  opacity: 0;
  visibility: hidden;
}

.htmx-request .htmx-indicator,
.htmx-request.htmx-indicator {
  opacity: 1;
  visibility: visible;
  transition: opacity 200ms ease-in;
}
```

#### package webtools/middles

Provides a generic sessions `http.Handler` which can be used to set and validate
user sessions. The primary interface is (optionally) implemented by using the
`oauth` and `identity` packages in this module.

```go
type Sessions[I identity.UserIdentity] interface {
    Create(I, time.Duration) *http.Cookie
    Lookup(*conceal.Text) (I, *http.Cookie, error)
    Delete(*conceal.Text) error
}
```

The `SecurityHTTP` middleware applies a baseline of security response headers
to every response it serves.

```go
handler := &middles.SecurityHTTP{
    Environment: environment, // gates Strict-Transport-Security on non-local
    CSP:         "",          // empty uses webtools.DefaultCSP
    H:           router,
}
```

The `RateLimitHTTP` middleware enforces a fixed-window rate limit on the
requests it serves, keyed by client IP by default.

```go
handler := &middles.RateLimitHTTP{
    Limiter: ratelimit.New(
        // allow 33 requests per hour
        ratelimit.WithLimit(33),
        ratelimit.WithWindow(time.Hour),
    ),
    H:       router,
}
```

Consider wrapping the OAuth login and callback routes with this middleware as
defense-in-depth against request flooding; see the OAuth notes below.

#### package webtools/ratelimit

Provides a thread-safe fixed-window rate limiter for stopping
denial-of-service attacks, keyed by an arbitrary string such as a client IP
address.

By default a limiter permits 33 attempts per hour and tracks 4096 distinct
keys before sweeping expired entries. Use `WithLimit`, `WithWindow`, and
`WithMaxBuckets` to override these defaults. Use `WithClock` to provide a
custom time source, which is useful for deterministic tests.

```go
limiter := ratelimit.New(
    ratelimit.WithLimit(33),
    ratelimit.WithWindow(time.Hour),
)
if !limiter.Allow(clientIP) {
    // too many requests
}
```

#### package webtools/httpclient

Provides a sharable `http.Client` that sets sensible values for maintaining a
pool of idle connections.

```go
client := httpclient.Get()
```

#### package webtools/middles/identity

Provides a set of generic structs used for marshaling identity. The interfaces
are (optionally) implemented by using the `oauth` and `identity` packages in
this module.

```go
type UserIdentity any

type UserSession[I UserIdentity] interface {
    Identity() I
    Token() *conceal.Text
    Active() bool
}
```

#### package webtools/middles/oauth

Provides implementations for cookie creation, session management, and TTL
enabled session token caching. Intended to be used as the implementation details
of the `middles` and `identity` packages, and by using the `nonces`, `applekeys`,
and `googlekeys` packages as OAuth provider token validators.

Session cookies carry only the opaque random session token; the user ID is
resolved from the server-side cache. Session cookies default to the
`__Host-session` name with `Secure`, `HttpOnly`, and `SameSite=Lax`.

```go
cookies, err := oauth.NewCookieFactory()

// for production, use a shared cache instead of an in-memory one
cache := oauth.NewVolatileCache[uint64](4096)

sessions, err := oauth.NewSessions(cookies, cache)

cookie := sessions.Create(userID, 24*time.Hour)
http.SetCookie(w, cookie)

// on logout, remove the server-side session and expire the browser cookie
done, err := sessions.Logout(token)
http.SetCookie(w, done)

// after a privilege change, rotate the session token
cookie, err := sessions.Rotate(token, 24*time.Hour)
http.SetCookie(w, cookie)
```

Use `oauth.WithSessionIdleTimeout(d)` with `NewSessions` for sliding session
expiration; the `SetSession` middleware writes the refreshed cookie on the
response automatically.

#### package webtools/middles/oauth/nonces

Provides an implementation to manage `nonce` values used during the OAuth token
exchange. The primary interface enables you to `Create` a nonce, and then
`Consume` the nonce exactly once. Nonces expire after a TTL and the number of
active nonces is bounded.

```go
type Mint interface {
    Create() (*conceal.Text, error)
    Consume(*conceal.Text) error
}

mint := nonces.New(
    nonces.WithTTL(10*time.Minute),
    nonces.WithCapacity(4096),
)
```

`Create` returns an error if the capacity is reached and no expired nonces can
be swept. Comparisons are performed against the full token using constant-time
equality.

#### package webtools/middles/oauth/applekeys

Provides an interface and implementation for validation JWT token claims as
issued by Apple.

```go
type Validator interface {
    Validate(oauth.ValidationRequest) (*Claims, error)
}

validator, err := applekeys.New(applekeys.SetClientID("com.example.app"))
```

#### package webtools/middles/oauth/googlekeys

Provides an interface and implementation for validation JWT token claims as
issued by Google.

```go
type Validator interface {
    Validate(oauth.ValidationRequest) (*Claims, error)
}

validator, err := googlekeys.New(googlekeys.SetClientID("com.example.app"))
```

### Notes on OAuth

The implementation details of what belongs in your `http.Handler` are currently
not a part of this suite of packages.

Firstly, you'll need to enable CSRF protection, which the Go standard library
has good support for as of Go 1.25; e.g.

```go
csrf := http.NewCrossOriginProtection()

// ...

server := &http.Server{
    Addr:    address,
    Handler: csrf.Handler(router),
}
```

OAuth callbacks are cross-site top-level GET navigations, which
`CrossOriginProtection` already permits by default. Do not add the identity
provider as a trusted origin: `AddTrustedOrigin` would allow that origin to make
unsafe (state-changing) requests to your application.

`CrossOriginProtection` prevents cross-origin browser requests against your own
endpoints, but it does not replace OAuth state/nonce binding: an attacker can
still trick a victim into completing an attacker-initiated login callback.
Always verify and consume `state` with `oauth.StateManager` and validate the ID
token nonce as shown below.

For getting users logged in via their oauth provider, you'll need to have
handler(s) that go through the oauth handshake. Use `oauth.StateManager` so that
each `state` value is opaque, single-use, bounded in lifetime, and bound to the
initiating browser with a double-submit cookie. Use the same value as the OIDC
`nonce` request parameter, and pass it to the validator when verifying the ID
token.

```go
states, err := oauth.NewStateManager()

// login handler:
state, cookie, err := states.Create()
http.SetCookie(w, cookie)
// redirect to provider with state=state.Unveil() and nonce=state.Unveil()

// callback handler:
code, state, err := oauth.ParseCodeState(r)
nonce, done, err := states.Verify(r, state)
http.SetCookie(w, done)
// exchange code for idToken, then:
claims, err := validator.Validate(oauth.ValidationRequest{Token: idToken, Nonce: nonce})
```

`StateManager` uses `__Host-oauth_state` with `Secure`, `HttpOnly`, and
`SameSite=Lax` by default. Pending states are stored in-process by `nonces`; if
you run multiple instances behind a load balancer, use sticky sessions or a
shared pending-state store.

It is worthwhile to wrap the OAuth login and callback routes with
`middles.RateLimitHTTP` (or otherwise limit request rates) as defense-in-depth
against request flooding:

```go
rateLimited := &middles.RateLimitHTTP{
    Limiter: ratelimit.New(
        ratelimit.WithLimit(33),
        ratelimit.WithWindow(time.Hour),
    ),
    H: oauthRouter,
}
```

This is complementary to, not a replacement for, the provider-side JWKS
fetching safeguards and state/nonce binding. `RateLimitHTTP` keys by client IP
by default, so a distributed attacker can still get requests through; the
OAuth key validators separately cap outbound JWKS fetches per provider
regardless of who sends the token.

### License

The `cattlecloud.net/go/webtools` module is opensource under the [BSD-3-Clause](LICENSE) license.
