package middles

import (
	"context"
	"net/http"
	"time"

	"cattlecloud.net/go/webtools/middles/identity"
	"github.com/shoenig/go-conceal"
)

type Sessions[I identity.UserIdentity] interface {
	// Create a new session for the given identity and ttl.
	Create(I, time.Duration) *http.Cookie

	// Lookup resolves the user identity associated with token. If the session
	// was refreshed (for example due to an idle timeout), a new cookie is
	// returned for the handler to set.
	Lookup(*conceal.Text) (I, *http.Cookie, error)

	// Delete terminates the session of the given token.
	Delete(*conceal.Text) error
}

// GetSession extracts the user session out of the http.Request, which will
// be an implementation of identity.UserSession.
//
// If on session is found, an implementation of identity.UserSession where
// .Active() always returns false is returned, indicating there is no session.
func GetSession[I identity.UserIdentity](r *http.Request) identity.UserSession[I] {
	value, ok := r.Context().Value(sessionContextKey).(identity.UserSession[I])
	if !ok {
		return &session[I]{
			active: false,
		}
	}
	return value
}

type userSessionKey struct{}

var sessionContextKey = userSessionKey{}

type SetSession[I identity.UserIdentity] struct {
	SessionCookieName string
	Sessions          Sessions[I]
	Next              http.Handler
}

func (ss *SetSession[I]) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	abort := func() {
		// explicitly set inactive; ensuring no operation requiring a session works
		none := &session[I]{active: false}
		ctx2 := context.WithValue(r.Context(), sessionContextKey, none)
		r2 := r.WithContext(ctx2)
		ss.Next.ServeHTTP(w, r2)
	}

	// try to get a cookie from the request
	cookie, cerr := r.Cookie(ss.SessionCookieName)

	// if no cookie, force no session on the context
	if cerr != nil || cookie.Value == "" {
		abort()
		return
	}

	// resolve the cookie token against the server-side session cache
	token := conceal.New(cookie.Value)
	id, refreshed, lerr := ss.Sessions.Lookup(token)
	if lerr != nil {
		// unknown, expired, or terminated session; assume no session
		abort()
		return
	}

	if refreshed != nil {
		http.SetCookie(w, refreshed)
	}

	// we found a matching token; we can allow the session
	live := &session[I]{id: id, token: token, active: true}
	ctx2 := context.WithValue(r.Context(), sessionContextKey, live)
	r2 := r.WithContext(ctx2)

	ss.Next.ServeHTTP(w, r2)
}

// session is a minimal implementation of identity.UserSession; useful for
// allowing an identity based session to be recognized as active or not.
type session[I identity.UserIdentity] struct {
	id     I
	token  *conceal.Text
	active bool
}

func (s *session[I]) Identity() I {
	return s.id
}

func (s *session[I]) Active() bool {
	return s.active
}

func (s *session[I]) Token() *conceal.Text {
	return s.token
}
