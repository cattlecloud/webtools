package applekeys

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth"
	"cattlecloud.net/go/webtools/middles/oauth/jwks"
	"github.com/golang-jwt/jwt/v5"
	"github.com/shoenig/go-conceal"
)

// public is the official oauth certificate endpoint for apple
const public = "https://appleid.apple.com/auth/keys"

const (
	// appleIssuer is the only valid issuer for Apple ID tokens.
	appleIssuer = "https://appleid.apple.com"

	// maxTokenBytes is the maximum accepted JWT size.
	maxTokenBytes = 8192

	// clockSkewLeeway is the tolerance permitted for time-based claims.
	clockSkewLeeway = 30 * time.Second
)

type Claims struct {
	// JWT standard types (scope: oidc)
	jwt.RegisteredClaims

	// Apple Custom Types (scope: email)
	Email           string `json:"email"`
	EmailVerified   bool   `json:"email_verified"`
	AuthorizedParty string `json:"azp"`
	Nonce           string `json:"nonce"`
}

type Options struct {
	endpoint   string
	httpClient *http.Client
	clientID   string
	now        func() time.Time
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

func New(opts ...OptionFunc) (Validator, error) {
	options := &Options{
		endpoint: public,
		now:      time.Now,
	}

	for _, opt := range opts {
		opt(options)
	}

	if options.clientID == "" {
		return nil, errors.New("oauth/applekeys: client ID is required")
	}

	keys := jwks.New(jwks.Config{
		URL:    options.endpoint,
		Client: options.httpClient,
		Parse:  parseAppleKeys,
		Clock:  options.now,
	})

	return &validator{
		keys: keys,
		id:   options.clientID,
		now:  options.now,
	}, nil
}

type Validator interface {
	Validate(oauth.ValidationRequest) (*Claims, error)
}

type validator struct {
	keys *jwks.Cache
	id   string
	now  func() time.Time
}

func (v *validator) Validate(req oauth.ValidationRequest) (*Claims, error) {
	token := req.Token
	nonce := req.Nonce

	if nonce == nil || nonce.IsZero() {
		return nil, errors.New("oauth/applekeys: expected nonce is required")
	}

	if len(token) > maxTokenBytes {
		return nil, errors.New("oauth/applekeys: Apple JWT exceeds maximum size")
	}

	claims, kid, err := v.parse(token)

	// If a cached key failed signature verification, the provider may have
	// rotated to a new key under the same kid. One bounded refresh + retry
	// handles that without exceeding the refresh cooldown.
	if errors.Is(err, jwt.ErrTokenSignatureInvalid) && kid != "" {
		if v.keys.Refresh() {
			claims, _, err = v.parse(token)
		}
	}

	// unable to get token or parse it
	if err != nil {
		return nil, fmt.Errorf("oauth/applekeys: unable to parse Apple JWT: %w", err)
	}

	if err := validateClaims(claims, v.id, nonce); err != nil {
		return nil, err
	}

	return claims, nil
}

func (v *validator) parse(token string) (*Claims, string, error) {
	claims := new(Claims)
	var kid string

	// parse the token into claims object
	_, err := jwt.ParseWithClaims(
		token,
		claims,
		func(t *jwt.Token) (any, error) {
			if t.Method != jwt.SigningMethodRS256 {
				return nil, errors.New("oauth/applekeys: unexpected signing method")
			}
			keyID, ok := t.Header["kid"].(string)
			if !ok || keyID == "" {
				return nil, errors.New("oauth/applekeys: missing or invalid kid header")
			}
			kid = keyID
			return v.keys.Get(keyID)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(appleIssuer),
		jwt.WithAudience(v.id),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkewLeeway),
		jwt.WithTimeFunc(v.now),
	)
	if err != nil {
		return nil, kid, err
	}

	return claims, kid, nil
}

func validateClaims(claims *Claims, clientID string, nonce *conceal.Text) error {
	if claims.Subject == "" {
		return errors.New("oauth/applekeys: Apple JWT subject is required")
	}

	if claims.IssuedAt == nil {
		return errors.New("oauth/applekeys: Apple JWT issued-at is required")
	}

	if !claims.EmailVerified {
		return errors.New("oauth/applekeys: Apple email is not verified")
	}

	if claims.AuthorizedParty != "" {
		if claims.AuthorizedParty != clientID {
			return errors.New("oauth/applekeys: Apple JWT authorized party not valid")
		}
	} else if len(claims.Audience) > 1 {
		return errors.New("oauth/applekeys: Apple JWT authorized party is required")
	}

	if claims.Nonce == "" {
		return errors.New("oauth/applekeys: Apple JWT nonce is required")
	}
	if !conceal.New(claims.Nonce).Equal(nonce) {
		return errors.New("oauth/applekeys: Apple JWT nonce is not valid")
	}

	return nil
}

type appleJWKS struct {
	Keys []json.RawMessage `json:"keys"`
}

type appleKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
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
		if key.Kid == "" || key.Kty != "RSA" || key.Alg != "RS256" || key.Use != "sig" {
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
