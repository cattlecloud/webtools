package identity

import "github.com/shoenig/go-conceal"

type UserIdentity any

// UserSession is a live session, established by a middleware after validating
// the session cookie and its associated server-side token.
type UserSession[I UserIdentity] interface {
	Identity() I
	Token() *conceal.Text
	Active() bool
}
