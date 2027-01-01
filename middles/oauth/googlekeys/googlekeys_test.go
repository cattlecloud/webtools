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

func TestValidator_Validate(t *testing.T) {
	t.Parallel()

	const kid = "test-key-id"
	const clientID = "test-case-client"

	// generate RSA keypair for testing
	privateKey, perr := rsa.GenerateKey(rand.Reader, 2048)
	must.NoError(t, perr)

	// encode public key into PEM format (as expected by validator)
	publicKey, berr := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	must.NoError(t, berr)
	publicKeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKey,
	})

	// create test server that returns our test case public key
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		data := map[string]string{
			kid: string(publicKeyPem),
		}
		jerr := json.NewEncoder(w).Encode(data)
		must.NoError(t, jerr)
	}))
	t.Cleanup(ts.Close)

	// initialize the validator pointing to test server
	v := New(
		SetHTTP(ts.Client()),
		SetClientID(clientID),
		SetEndpoint(ts.URL),
	)

	// create signed JWT satisfying the Google claims validator
	// i.e. should look like a real Google JWT
	now := time.Now()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://accounts.google.com",
			Audience:  jwt.ClaimStrings{clientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   "1234567890",
		},
		Email:         "tester@example.com",
		EmailVerified: true,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid // link the token to our key ID
	signedToken, err := token.SignedString(privateKey)
	must.NoError(t, err)

	// finally do the actual validation
	validation, verr := v.Validate(signedToken)
	must.NoError(t, verr)

	// ensure the token claims are as expected
	must.Eq(t, "tester@example.com", validation.Email)
	must.True(t, validation.EmailVerified)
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
		_, _ = w.Write([]byte(`{"key1": 123, "key2": "not-a-pem"}`))
	}))
	t.Cleanup(ts.Close)

	v := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)

	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://accounts.google.com",
			Audience:  jwt.ClaimStrings{"test-client"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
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

	v := New(
		SetHTTP(ts.Client()),
		SetClientID("test-client"),
		SetEndpoint(ts.URL),
	)

	privateKey := testPrivateKey(t)
	for i := range 50 {
		claims := &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://accounts.google.com",
				Audience:  jwt.ClaimStrings{"test-client"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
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
