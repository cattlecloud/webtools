package googlekeys

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth/jwks"
	"github.com/golang-jwt/jwt/v5"
)

// public is the official oauth certificate endpoint for google
const public = "https://www.googleapis.com/oauth2/v1/certs"

// maxTokenBytes is the maximum accepted JWT size.
const maxTokenBytes = 8192

type Claims struct {
	// JWT standard types (scope: oidc)
	jwt.RegisteredClaims

	// Google custom types (scope: email)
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
		Parse:  parseGoogleKeys,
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

func (g *validator) Validate(token string) (*Claims, error) {
	if len(token) > maxTokenBytes {
		return nil, errors.New("oauth/googlekeys: Google JWT exceeds maximum size")
	}

	now := time.Now().UTC().Unix()

	claims := new(Claims)

	// parse the token into claims object
	parsed, err := jwt.ParseWithClaims(
		token,
		claims,
		func(t *jwt.Token) (any, error) {
			keyID := fmt.Sprintf("%s", t.Header["kid"])
			return g.keys.Get(keyID)
		},
	)

	// unable to get token or parse it
	if err != nil {
		return nil, fmt.Errorf("oauth/googlekeys: unable to parse Google JWT: %w", err)
	}

	claims2, ok := parsed.Claims.(*Claims)
	if !ok {
		return nil, errors.New("oauth/googlekeys: Google JWT is malformed")
	}

	if claims2.Issuer != "accounts.google.com" && claims2.Issuer != "https://accounts.google.com" {
		return nil, errors.New("oauth/googlekeys: Google JWT iss is not valid")
	}

	if !slices.Contains(claims.Audience, g.id) {
		return nil, errors.New("oauth/googlekeys: Google JWT aud is not valid")
	}

	if claims2.ExpiresAt.Unix() < now {
		return nil, errors.New("oauth/googlekeys: Google JWT is expired")
	}

	if !claims2.EmailVerified {
		return nil, errors.New("oauth/googlekeys: Google email is not verified")
	}

	return claims2, nil
}

func parseGoogleKeys(body []byte) (map[string]*rsa.PublicKey, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("oauth/googlekeys: unable to decode certs: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(doc))
	for kid, raw := range doc {
		if kid == "" {
			continue
		}

		var pem string
		if err := json.Unmarshal(raw, &pem); err != nil {
			continue
		}

		public, err := jwt.ParseRSAPublicKeyFromPEM([]byte(pem))
		if err != nil {
			continue
		}

		keys[kid] = public
	}
	return keys, nil
}
