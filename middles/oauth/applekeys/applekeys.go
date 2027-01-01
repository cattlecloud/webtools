package applekeys

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth/jwks"
	"github.com/golang-jwt/jwt/v5"
)

// public is the official oauth certificate endpoint for apple
const public = "https://appleid.apple.com/auth/keys"

// maxTokenBytes is the maximum accepted JWT size.
const maxTokenBytes = 8192

type Claims struct {
	// JWT standard types (scope: oidc)
	jwt.RegisteredClaims

	// Apple Custom Types (scope: email)
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

type Options struct {
	endpoint   string
	httpClient *http.Client
	clientID   string
}

type OptionFunc func(*Options)

func SetHTTP(client *http.Client) OptionFunc {
	return func(o *Options) { o.httpClient = client }
}

func SetClientID(id string) OptionFunc {
	return func(o *Options) { o.clientID = id }
}

func SetEndpoint(s string) OptionFunc {
	return func(o *Options) { o.endpoint = s }
}

func New(opts ...OptionFunc) Validator {
	options := &Options{
		endpoint: public,
	}

	for _, opt := range opts {
		opt(options)
	}

	keys := jwks.New(jwks.Config{
		URL:    options.endpoint,
		Client: options.httpClient,
		Parse:  parseAppleKeys,
	})

	return &validator{
		keys: keys,
		id:   options.clientID,
	}
}

type Validator interface {
	Validate(string) (*Claims, error)
}

type validator struct {
	keys *jwks.Cache
	id   string
}

func (v *validator) Validate(token string) (*Claims, error) {
	if len(token) > maxTokenBytes {
		return nil, errors.New("oauth/applekeys: Apple JWT exceeds maximum size")
	}

	claims := new(Claims)

	// parse the token into claims object
	parsed, err := jwt.ParseWithClaims(
		token,
		claims,
		func(t *jwt.Token) (any, error) {
			keyID := fmt.Sprintf("%s", t.Header["kid"])
			return v.keys.Get(keyID)
		},
	)

	// unable to get token or parse it
	if err != nil {
		return nil, fmt.Errorf("oauth/applekeys: unable to parse Apple JWT: %w", err)
	}

	if !parsed.Valid {
		return nil, errors.New("oauth/applekeys: Apple JWT not valid")
	}

	if claims.Issuer != "https://appleid.apple.com" {
		return nil, errors.New("oauth/applekeys: Apple JWT issuer not valid")
	}

	if !slices.Contains(claims.Audience, v.id) {
		return nil, errors.New("oauth/applekeys: Apple JWT audience not valid")
	}

	if claims.ExpiresAt.Before(time.Now()) {
		return nil, errors.New("oauth/applekeys: Apple JWT is expired")
	}

	if !claims.EmailVerified {
		return nil, errors.New("oauth/applekeys: Apple email is not verified")
	}

	return claims, nil
}

type appleJWKS struct {
	Keys []json.RawMessage `json:"keys"`
}

type appleKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func parseAppleKeys(body []byte) (map[string]*rsa.PublicKey, error) {
	var doc appleJWKS
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("oauth/applekeys: unable to decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, raw := range doc.Keys {
		var key appleKey
		if err := json.Unmarshal(raw, &key); err != nil {
			continue
		}
		if key.Kid == "" || key.Kty != "RSA" {
			continue
		}

		nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			continue
		}

		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)
		if n.BitLen() < 2048 || !e.IsInt64() {
			continue
		}

		exp := e.Int64()
		if exp < 3 || exp > (1<<31-1) || exp%2 == 0 {
			continue
		}

		keys[key.Kid] = &rsa.PublicKey{N: n, E: int(exp)}
	}
	return keys, nil
}
