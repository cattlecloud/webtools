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

	"cattlecloud.net/go/webtools/middles/oauth"
	"github.com/golang-jwt/jwt/v5"
	"github.com/shoenig/go-conceal"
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
	nonce      *conceal.Text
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
				{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": n, "e": e},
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
		nonce:      conceal.New("apple-test-nonce-1234"),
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
		Nonce:         e.nonce.Unveil(),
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

func mustError(t *testing.T, v Validator, token string, nonce *conceal.Text) {
	t.Helper()
	claims, err := v.Validate(oauth.ValidationRequest{Token: token, Nonce: nonce})
	must.Error(t, err)
	must.Nil(t, claims)
}

func mustValid(t *testing.T, v Validator, token string, nonce *conceal.Text) *Claims {
	t.Helper()
	claims, err := v.Validate(oauth.ValidationRequest{Token: token, Nonce: nonce})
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

	validatedClaims := mustValid(t, env.validator, token, env.nonce)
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
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("expired", func(t *testing.T) {
		claims := env.claims()
		claims.ExpiresAt = jwt.NewNumericDate(env.now.Add(-time.Minute))
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("expired-within-leeway", func(t *testing.T) {
		claims := env.claims()
		claims.ExpiresAt = jwt.NewNumericDate(env.now.Add(-10 * time.Second))
		mustValid(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("not-before-in-future", func(t *testing.T) {
		claims := env.claims()
		claims.NotBefore = jwt.NewNumericDate(env.now.Add(2 * time.Minute))
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("not-before-within-leeway", func(t *testing.T) {
		claims := env.claims()
		claims.NotBefore = jwt.NewNumericDate(env.now.Add(10 * time.Second))
		mustValid(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("issued-at-in-future", func(t *testing.T) {
		claims := env.claims()
		claims.IssuedAt = jwt.NewNumericDate(env.now.Add(2 * time.Minute))
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("missing-issued-at", func(t *testing.T) {
		claims := env.claims()
		claims.IssuedAt = nil
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("missing-subject", func(t *testing.T) {
		claims := env.claims()
		claims.Subject = ""
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("wrong-issuer", func(t *testing.T) {
		claims := env.claims()
		claims.Issuer = "https://evil.example.com"
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("wrong-audience", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{"some-other-client"}
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("multiple-audiences-without-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("multiple-audiences-wrong-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		claims.AuthorizedParty = "other-client"
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("multiple-audiences-matching-azp", func(t *testing.T) {
		claims := env.claims()
		claims.Audience = jwt.ClaimStrings{env.clientID, "other-client"}
		claims.AuthorizedParty = env.clientID
		mustValid(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("single-audience-wrong-azp", func(t *testing.T) {
		claims := env.claims()
		claims.AuthorizedParty = "other-client"
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("email-not-verified", func(t *testing.T) {
		claims := env.claims()
		claims.EmailVerified = false
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("missing-nonce-claim", func(t *testing.T) {
		claims := env.claims()
		claims.Nonce = ""
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("wrong-nonce-claim", func(t *testing.T) {
		claims := env.claims()
		claims.Nonce = "different-nonce"
		mustError(t, env.validator, tokenFor(claims), env.nonce)
	})

	t.Run("wrong-algorithm-rs384", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodRS384, env.claims(), env.privateKey)
		mustError(t, env.validator, token, env.nonce)
	})

	t.Run("wrong-algorithm-hs256", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodHS256, env.claims(), []byte("secret"))
		mustError(t, env.validator, token, env.nonce)
	})

	t.Run("wrong-algorithm-none", func(t *testing.T) {
		token := env.sign(t, jwt.SigningMethodNone, env.claims(), jwt.UnsafeAllowNoneSignatureType)
		mustError(t, env.validator, token, env.nonce)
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

	mustError(t, env.validator, signWithoutKid(nil, false), env.nonce)
	mustError(t, env.validator, signWithoutKid("", true), env.nonce)
	mustError(t, env.validator, signWithoutKid(123, true), env.nonce)

	// invalid kid headers fail before touching the JWKS cache
	must.Eq(t, baseHits, env.hits.Load())
}

func TestValidator_ExpectedNonceRequired(t *testing.T) {
	t.Parallel()

	env := newAppleTestEnv(t)
	token := env.sign(t, jwt.SigningMethodRS256, env.claims(), env.privateKey)
	baseHits := env.hits.Load()

	_, err := env.validator.Validate(oauth.ValidationRequest{Token: token})
	must.Error(t, err)

	_, err = env.validator.Validate(oauth.ValidationRequest{Token: token, Nonce: conceal.New("")})
	must.Error(t, err)

	// missing expected nonce fails before touching the JWKS cache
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
				{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": n, "e": e},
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
		Nonce:         "apple-clock-nonce",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(privateKey)
	must.NoError(t, err)

	expectedNonce := conceal.New("apple-clock-nonce")
	mustValid(t, v, signed, expectedNonce)

	// once the injected clock passes expiration plus leeway, the token fails
	now = now.Add(5*time.Minute + clockSkewLeeway + time.Second)
	mustError(t, v, signed, expectedNonce)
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
	_, err = v.Validate(oauth.ValidationRequest{Token: token, Nonce: conceal.New("test-nonce")})
	must.Error(t, err)
	must.Eq(t, 0, hits)
}

func TestValidator_MalformedJWKS(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[
			{"kid":"", "kty":"RSA", "alg":"RS256", "use":"sig", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-kty", "kty":"EC", "alg":"RS256", "use":"sig", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-alg", "kty":"RSA", "alg":"RS384", "use":"sig", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-use", "kty":"RSA", "alg":"RS256", "use":"enc", "n":"AQAB", "e":"AQAB"},
			{"kid":"missing-alg-use", "kty":"RSA", "n":"AQAB", "e":"AQAB"},
			{"kid":"bad-n", "kty":"RSA", "alg":"RS256", "use":"sig", "n":"!!!", "e":"AQAB"},
			{"kid":"small", "kty":"RSA", "alg":"RS256", "use":"sig", "n":"AQAB", "e":"AQAB"},
			{"kid":123, "kty":"RSA", "alg":"RS256", "use":"sig", "n":"AQAB", "e":"AQAB"}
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
		Nonce:         "test-nonce",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "small"
	signed, err := token.SignedString(privateKey)
	must.NoError(t, err)

	_, err = v.Validate(oauth.ValidationRequest{Token: signed, Nonce: conceal.New("test-nonce")})
	must.Error(t, err)
}

func TestParseAppleKeys(t *testing.T) {
	t.Parallel()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())

	baseKey := func() map[string]any {
		return map[string]any{
			"kid": "kid-1",
			"kty": "RSA",
			"alg": "RS256",
			"use": "sig",
			"n":   n,
			"e":   e,
		}
	}

	parse := func(t *testing.T, keys ...map[string]any) map[string]*rsa.PublicKey {
		t.Helper()
		body, jerr := json.Marshal(map[string]any{"keys": keys})
		must.NoError(t, jerr)
		result, perr := parseAppleKeys(body)
		must.NoError(t, perr)
		return result
	}

	t.Run("valid", func(t *testing.T) {
		result := parse(t, baseKey())
		must.MapLen(t, 1, result)
		must.True(t, result["kid-1"] != nil)
	})

	t.Run("wrong kty", func(t *testing.T) {
		k := baseKey()
		k["kty"] = "EC"
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("wrong alg", func(t *testing.T) {
		k := baseKey()
		k["alg"] = "RS384"
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("wrong use", func(t *testing.T) {
		k := baseKey()
		k["use"] = "enc"
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("missing alg", func(t *testing.T) {
		k := baseKey()
		delete(k, "alg")
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("missing use", func(t *testing.T) {
		k := baseKey()
		delete(k, "use")
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("small modulus", func(t *testing.T) {
		k := baseKey()
		k["n"] = "AQAB"
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("exponent 1", func(t *testing.T) {
		k := baseKey()
		k["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(1).Bytes())
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("even exponent", func(t *testing.T) {
		k := baseKey()
		k["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(2).Bytes())
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("exponent exceeds int32", func(t *testing.T) {
		k := baseKey()
		huge := new(big.Int).SetUint64((1 << 31) + 1)
		k["e"] = base64.RawURLEncoding.EncodeToString(huge.Bytes())
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("exponent exceeds int64", func(t *testing.T) {
		k := baseKey()
		huge := new(big.Int).Lsh(big.NewInt(1), 100)
		huge.SetBit(huge, 0, 1) // make it odd
		k["e"] = base64.RawURLEncoding.EncodeToString(huge.Bytes())
		must.MapLen(t, 0, parse(t, k))
	})

	t.Run("invalid json", func(t *testing.T) {
		_, perr := parseAppleKeys([]byte(`{not-json`))
		must.Error(t, perr)
	})
}

func TestValidator_KeyRotation(t *testing.T) {
	t.Parallel()

	const kid = "rotating-kid"
	const clientID = "test-client"

	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	var current atomic.Pointer[rsa.PublicKey]
	current.Store(&key1.PublicKey)

	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		pub := current.Load()
		n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": n, "e": e,
			}},
		})
	}))
	t.Cleanup(ts.Close)

	baseNow := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := baseNow
	v, err := New(
		SetHTTP(ts.Client()),
		SetClientID(clientID),
		SetEndpoint(ts.URL),
		withClock(func() time.Time { return now }),
	)
	must.NoError(t, err)

	claims := func() *Claims {
		return &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    appleIssuer,
				Audience:  jwt.ClaimStrings{clientID},
				ExpiresAt: jwt.NewNumericDate(baseNow.Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(baseNow),
				Subject:   "apple-user-123",
			},
			Email:         "apple-tester@example.com",
			EmailVerified: true,
			Nonce:         "rotation-nonce",
		}
	}

	sign := func(key *rsa.PrivateKey) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims())
		token.Header["kid"] = kid
		signed, serr := token.SignedString(key)
		must.NoError(t, serr)
		return signed
	}

	nonce := conceal.New("rotation-nonce")
	token1 := sign(key1)
	mustValid(t, v, token1, nonce)
	must.Eq(t, int64(1), hits.Load())

	// rotate the provider key under the same kid
	current.Store(&key2.PublicKey)
	token2 := sign(key2)

	// cooldown blocks the refresh attempt
	mustError(t, v, token2, nonce)
	must.Eq(t, int64(1), hits.Load())

	// after cooldown, the validator refreshes once and succeeds on retry
	now = baseNow.Add(2 * time.Minute)
	mustValid(t, v, token2, nonce)
	must.Eq(t, int64(2), hits.Load())

	// an invalid signature for the same kid still fails
	mustError(t, v, token1, nonce)
	must.Eq(t, int64(2), hits.Load())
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
			Nonce:         "test-nonce",
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "random-" + strconv.Itoa(i)
		signed, serr := token.SignedString(privateKey)
		must.NoError(t, serr)

		_, verr := v.Validate(oauth.ValidationRequest{Token: signed, Nonce: conceal.New("test-nonce")})
		must.Error(t, verr)
	}

	must.Eq(t, int64(1), hits.Load())
}
