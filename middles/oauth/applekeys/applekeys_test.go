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

func TestValidator_Validate(t *testing.T) {
	t.Parallel()

	const kid = "test-apple-kid"
	const clientID = "test-apple-client"

	// generate RSA keypair for testing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	// prepare the public key components (n and e) in Base64 RawURL format
	n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())

	// exponent is usually 65537 (AQAB in base64)
	eb := big.NewInt(int64(privateKey.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eb)

	// create test server that mimics Apple's JWKS endpoint
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := map[string]any{
			"keys": []map[string]string{
				{
					"kid": kid,
					"kty": "RSA",
					"n":   n,
					"e":   e,
				},
			},
		}
		jerr := json.NewEncoder(w).Encode(resp)
		must.NoError(t, jerr)
	}))
	t.Cleanup(ts.Close)

	// initialize the validator pointing to the test server
	v := New(
		SetHTTP(ts.Client()),
		SetClientID(clientID),
		SetEndpoint(ts.URL),
	)

	// create signed JWT satisfying the Apple claims validator
	// i.e. should look like a real Apple JWT
	now := time.Now()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://appleid.apple.com",
			Audience:  jwt.ClaimStrings{clientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   "apple-user-123",
		},
		Email:         "apple-tester@example.com",
		EmailVerified: true,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	signedToken, err := token.SignedString(privateKey)
	must.NoError(t, err)

	// finally do the actual validation
	validatedClaims, err := v.Validate(signedToken)

	// ensure the token claims are as expected
	must.NoError(t, err)
	must.Eq(t, "apple-tester@example.com", validatedClaims.Email)
	must.True(t, validatedClaims.EmailVerified)
	must.Eq(t, "apple-user-123", validatedClaims.Subject)
}

func TestValidator_OversizedToken(t *testing.T) {
	t.Parallel()

	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)

	v := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)

	token := strings.Repeat("a", maxTokenBytes+1)
	_, err := v.Validate(token)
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

	v := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	now := time.Now()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://appleid.apple.com",
			Audience:  jwt.ClaimStrings{"test-client"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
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

	v := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, err)

	for i := range 50 {
		now := time.Now()
		claims := &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://appleid.apple.com",
				Audience:  jwt.ClaimStrings{"test-client"},
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				Subject:   "apple-user-123",
			},
			Email:         "apple-tester@example.com",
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
