package googlekeys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

type googleTestEnv struct {
	validator  Validator
	privateKey *rsa.PrivateKey
	now        time.Time
	clientID   string
	kid        string
	hits       *atomic.Int64
}

func newGoogleTestEnv(t *testing.T) *googleTestEnv {
	t.Helper()

	const kid = "test-key-id"
	const clientID = "test-case-client"

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	publicKey, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	must.NoError(t, err)
	publicKeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKey,
	})

	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		data := map[string]string{kid: string(publicKeyPem)}
		jerr := json.NewEncoder(w).Encode(data)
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

	return &googleTestEnv{
		validator:  v,
		privateKey: privateKey,
		now:        now,
		clientID:   clientID,
		kid:        kid,
		hits:       &hits,
	}
}

func (e *googleTestEnv) claims() *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://accounts.google.com",
			Audience:  jwt.ClaimStrings{e.clientID},
			ExpiresAt: jwt.NewNumericDate(e.now.Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(e.now),
			Subject:   "1234567890",
		},
		Email:         "tester@example.com",
		EmailVerified: true,
	}
}

func (e *googleTestEnv) sign(t *testing.T, method jwt.SigningMethod, claims jwt.Claims, key any) string {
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

	env := newGoogleTestEnv(t)
	token := env.sign(t, jwt.SigningMethodRS256, env.claims(), env.privateKey)

	validation := mustValid(t, env.validator, token)
	must.Eq(t, "tester@example.com", validation.Email)
	must.True(t, validation.EmailVerified)
	must.Eq(t, "1234567890", validation.Subject)
	must.Eq(t, int64(1), env.hits.Load())
}

func TestValidator_Hardening(t *testing.T) {
	t.Parallel()

	env := newGoogleTestEnv(t)
	tokenFor := func(claims *Claims) string {
		return env.sign(t, jwt.SigningMethodRS256, claims, env.privateKey)
	}

	t.Run("issued-by-bare-issuer", func(t *testing.T) {
		claims := env.claims()
		claims.Issuer = "accounts.google.com"
		mustValid(t, env.validator, tokenFor(claims))
	})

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

	env := newGoogleTestEnv(t)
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

	const kid = "test-key-id"
	const clientID = "test-case-client"

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	publicKey, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	must.NoError(t, err)
	publicKeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKey,
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{kid: string(publicKeyPem)})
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
			Issuer:    "https://accounts.google.com",
			Audience:  jwt.ClaimStrings{clientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   "1234567890",
		},
		Email:         "tester@example.com",
		EmailVerified: true,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(privateKey)
	must.NoError(t, err)

	mustValid(t, v, signed)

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
		_, _ = w.Write([]byte(`{"key1": 123, "key2": "not-a-pem"}`))
	}))
	t.Cleanup(ts.Close)

	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)
	must.NoError(t, err)

	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://accounts.google.com",
			Audience:  jwt.ClaimStrings{"test-client"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   "1234567890",
		},
		Email:         "tester@example.com",
		EmailVerified: true,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "key1"
	signed, err := token.SignedString(testPrivateKey(t))
	must.NoError(t, err)

	_, err = v.Validate(signed)
	must.Error(t, err)
}

func TestValidator_UnknownKidsLimitedFetches(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{})
	}))
	t.Cleanup(ts.Close)

	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)
	must.NoError(t, err)

	privateKey := testPrivateKey(t)
	for i := range 50 {
		claims := &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://accounts.google.com",
				Audience:  jwt.ClaimStrings{"test-client"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(time.Now()),
				Subject:   "1234567890",
			},
			Email:         "tester@example.com",
			EmailVerified: true,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "random-" + strconv.Itoa(i)
		signed, err := token.SignedString(privateKey)
		must.NoError(t, err)

		_, err = v.Validate(signed)
		must.Error(t, err)
	}

	must.Eq(t, int64(1), hits.Load())
}

func testPrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)
	return privateKey
}
