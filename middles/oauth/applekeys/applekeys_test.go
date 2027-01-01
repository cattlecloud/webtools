package applekeys

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/shoenig/test/must"
)

func withClock(now func() time.Time) OptionFunc {
	return func(o *Options) { o.now = now }
}

type appleTestEnv struct {
	validator  Validator
	privateKey *rsa.PrivateKey
	now        time.Time
	clientID   string
	kid        string
	hits       *atomic.Int64
}

func newAppleTestEnv(t *testing.T) *appleTestEnv {
	t.Helper()

	const kid = "test-apple-kid"
	const clientID = "test-apple-client"

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())

	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		resp := map[string]any{
			"keys": []map[string]string{
				{"kid": kid, "kty": "RSA", "n": n, "e": e},
			},
		}
		jerr := json.NewEncoder(w).Encode(resp)
		must.NoError(t, jerr)
	}))
	t.Cleanup(ts.Close)

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID(clientID),
		SetEndpoint(ts.URL),
		withClock(func() time.Time { return now }),
	)
	must.NoError(t, err)

	return &appleTestEnv{
		validator:  v,
		privateKey: privateKey,
		now:        now,
		clientID:   clientID,
		kid:        kid,
		hits:       &hits,
	}
}

func (e *appleTestEnv) claims() *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    appleIssuer,
			Audience:  jwt.ClaimStrings{e.clientID},
			ExpiresAt: jwt.NewNumericDate(e.now.Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(e.now),
			Subject:   "apple-user-123",
		},
		Email:         "apple-tester@example.com",
		EmailVerified: true,
	}
}

func (e *appleTestEnv) sign(t *testing.T, method jwt.SigningMethod, claims jwt.Claims, key any) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = e.kid
	signed, err := token.SignedString(key)
	must.NoError(t, err)
	return signed
}

func mustError(t *testing.T, v Validator, token string) {
	t.Helper()
	claims, err := v.Validate(token)
	must.Error(t, err)
	must.Nil(t, claims)
}

func mustValid(t *testing.T, v Validator, token string) *Claims {
	t.Helper()
	claims, err := v.Validate(token)
	must.NoError(t, err)
	must.NotNil(t, claims)
	return claims
}

func TestNew_RequiresClientID(t *testing.T) {
	t.Parallel()

	v, err := New()
	must.Error(t, err)
	must.Nil(t, v)

	v, err = New(SetClientID(""))
	must.Error(t, err)
	must.Nil(t, v)

	v, err = New(SetClientID("test-client"))
	must.NoError(t, err)
	must.NotNil(t, v)
}

func TestValidator_Validate(t *testing.T) {
	t.Parallel()

	env := newAppleTestEnv(t)
	token := env.sign(t, jwt.SigningMethodRS256, env.claims(), env.privateKey)

	validatedClaims := mustValid(t, env.validator, token)
	must.Eq(t, "apple-tester@example.com", validatedClaims.Email)
	must.True(t, validatedClaims.EmailVerified)
	must.Eq(t, "apple-user-123", validatedClaims.Subject)
	must.Eq(t, int64(1), env.hits.Load())
}

func TestValidator_Hardening(t *testing.T) {
	t.Parallel()

	env := newAppleTestEnv(t)
	tokenFor := func(claims *Claims) string {
		return env.sign(t, jwt.SigningMethodRS256, claims, env.privateKey)
	}

	t.Run("missing-exp", func(t *testing.T) {
		claims := env.claims()
		claims.ExpiresAt = nil
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("expired", func(t *testing.T) {
		claims := env.claims()
		claims.ExpiresAt = jwt.NewNumericDate(env.now.Add(-time.Minute))
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("expired-within-leeway", func(t *testing.T) {
		claims := env.claims()
		claims.ExpiresAt = jwt.NewNumericDate(env.now.Add(-10 * time.Second))
		mustValid(t, env.validator, tokenFor(claims))
	})

	t.Run("not-before-in-future", func(t *testing.T) {
		claims := env.claims()
		claims.NotBefore = jwt.NewNumericDate(env.now.Add(2 * time.Minute))
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("not-before-within-leeway", func(t *testing.T) {
		claims := env.claims()
		claims.NotBefore = jwt.NewNumericDate(env.now.Add(10 * time.Second))
		mustValid(t, env.validator, tokenFor(claims))
	})

	t.Run("issued-at-in-future", func(t *testing.T) {
		claims := env.claims()
		claims.IssuedAt = jwt.NewNumericDate(env.now.Add(2 * time.Minute))
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("missing-issued-at", func(t *testing.T) {
		claims := env.claims()
		claims.IssuedAt = nil
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("missing-subject", func(t *testing.T) {
		claims := env.claims()
		claims.Subject = ""
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("wrong-issuer", func(t *testing.T) {
		claims := env.claims()
		claims.Issuer = "https://evil.example.com"
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("wrong-audience", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{"some-other-client"}
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("multiple-audiences-without-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("multiple-audiences-wrong-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		claims.AuthorizedParty = "other-client"
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("multiple-audiences-matching-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		claims.AuthorizedParty = env.clientID
		mustValid(t, env.validator, tokenFor(claims))
	})

	t.Run("single-audience-wrong-azp", func(t *testing.T) {
		claims := env.claims()
		claims.AuthorizedParty = "other-client"
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("email-not-verified", func(t *testing.T) {
		claims := env.claims()
		claims.EmailVerified = false
		mustError(t, env.validator, tokenFor(claims))
	})

	t.Run("wrong-algorithm-rs384", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodRS384, env.claims(), env.privateKey)
		mustError(t, env.validator, token)
	})

	t.Run("wrong-algorithm-hs256", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodHS256, env.claims(), []byte("secret"))
		mustError(t, env.validator, token)
	})

	t.Run("wrong-algorithm-none", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodNone, env.claims(), jwt.UnsafeAllowNoneSignatureType)
		mustError(t, env.validator, token)
	})
}

func TestValidator_KidRequired(t *testing.T) {
	t.Parallel()

	env := newAppleTestEnv(t)
	baseHits := env.hits.Load()

	signWithoutKid := func(kid any, set bool) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, env.claims())
		if set {
			token.Header["kid"] = kid
		}
		signed, err := token.SignedString(env.privateKey)
		must.NoError(t, err)
		return signed
	}

	mustError(t, env.validator, signWithoutKid(nil, false))
	mustError(t, env.validator, signWithoutKid("", true))
	mustError(t, env.validator, signWithoutKid(123, true))

	// invalid kid headers fail before touching the JWKS cache
	must.Eq(t, baseHits, env.hits.Load())
}

func TestValidator_Clock(t *testing.T) {
	t.Parallel()

	const kid = "test-apple-kid"
	const clientID = "test-apple-client"

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := map[string]any{
			"keys": []map[string]string{
				{"kid": kid, "kty": "RSA", "n": n, "e": e},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(ts.Close)

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID(clientID),
		SetEndpoint(ts.URL),
		withClock(func() time.Time { return now }),
	)
	must.NoError(t, err)

	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    appleIssuer,
			Audience:  jwt.ClaimStrings{clientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   "apple-user-123",
		},
		Email:         "apple-tester@example.com",
		EmailVerified: true,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(privateKey)
	must.NoError(t, err)

	mustValid(t, v, signed)

	// once the injected clock passes expiration plus leeway, the token fails
	now = now.Add(5*time.Minute + clockSkewLeeway + time.Second)
	mustError(t, v, signed)
}

func TestValidator_OversizedToken(t *testing.T) {
	t.Parallel()

	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)

	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)
	must.NoError(t, err)

	token := strings.Repeat("a", maxTokenBytes+1)
	_, err = v.Validate(token)
	must.Error(t, err)
	must.Eq(t, 0, hits)
}

func TestValidator_MalformedJWKS(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[
			{"kid":"", "kty":"RSA", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-kty", "kty":"EC", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-n", "kty":"RSA", "n":"!!!", "e":"AQAB"},
			{"kid":"small", "kty":"RSA", "n":"AQAB", "e":"AQAB"},
			{"kid":123, "kty":"RSA", "n":"AQAB", "e":"AQAB"}
		]}`))
	}))
	t.Cleanup(ts.Close)

	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)
	must.NoError(t, err)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	now := time.Now()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://appleid.apple.com",
			Audience:  jwt.ClaimStrings{"test-client"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   "apple-user-123",
		},
		Email:         "apple-tester@example.com",
		EmailVerified: true,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "small"
	signed, err := token.SignedString(privateKey)
	must.NoError(t, err)

	_, err = v.Validate(signed)
	must.Error(t, err)
}

func TestValidator_UnknownKidsLimitedFetches(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
	}))
	t.Cleanup(ts.Close)

	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)
	must.NoError(t, err)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	for i := range 50 {
		now := time.Now()
		claims := &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://appleid.apple.com",
				Audience:  jwt.ClaimStrings{"test-client"},
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(now),
				Subject:   "apple-user-123",
			},
			Email:         "apple-tester@example.com",
			EmailVerified: true,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "random-" + strconv.Itoa(i)
		signed, serr := token.SignedString(privateKey)
		must.NoError(t, serr)

		_, verr := v.Validate(signed)
		must.Error(t, verr)
	}

	must.Eq(t, int64(1), hits.Load())
}
