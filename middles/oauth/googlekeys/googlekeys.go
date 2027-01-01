package googlekeys

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"cattlecloud.net/go/webtools/middles/oauth"
	"cattlecloud.net/go/webtools/middles/oauth/jwks"
	"github.com/golang-jwt/jwt/v5"
	"github.com/shoenig/go-conceal"
)

// public is the official oauth certificate endpoint for google
const public = "https://www.googleapis.com/oauth2/v1/certs"

const (
	// maxTokenBytes is the maximum accepted JWT size.
	maxTokenBytes = 8192

	// clockSkewLeeway is the tolerance permitted for time-based claims.
	clockSkewLeeway = 30 * time.Second
)

type Claims struct {
	// JWT standard types (scope: oidc)
	jwt.RegisteredClaims

	// Google custom types (scope: email)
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
		return nil, errors.New("oauth/googlekeys: client ID is required")
	}

	keys := jwks.New(jwks.Config{
		URL:    options.endpoint,
		Client: options.httpClient,
		Parse:  parseGoogleKeys,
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

func (g *validator) Validate(req oauth.ValidationRequest) (*Claims, error) {
	token := req.Token
	nonce := req.Nonce

	if nonce == nil || nonce.IsZero() {
		return nil, errors.New("oauth/googlekeys: expected nonce is required")
	}

	if len(token) > maxTokenBytes {
		return nil, errors.New("oauth/googlekeys: Google JWT exceeds maximum size")
	}

	claims, kid, err := g.parse(token)

	// If a cached key failed signature verification, the provider may have
	// rotated to a new key under the same kid. One bounded refresh + retry
	// handles that without exceeding the refresh cooldown.
	if errors.Is(err, jwt.ErrTokenSignatureInvalid) && kid != "" {
		if g.keys.Refresh() {
			claims, _, err = g.parse(token)
		}
	}

	// unable to get token or parse it
	if err != nil {
		return nil, fmt.Errorf("oauth/googlekeys: unable to parse Google JWT: %w", err)
	}

	if err := validateClaims(claims, g.id, nonce); err != nil {
		return nil, err
	}

	return claims, nil
}

func (g *validator) parse(token string) (*Claims, string, error) {
	claims := new(Claims)
	var kid string

	// parse the token into claims object
	_, err := jwt.ParseWithClaims(
		token,
		claims,
		func(t *jwt.Token) (any, error) {
			if t.Method != jwt.SigningMethodRS256 {
				return nil, errors.New("oauth/googlekeys: unexpected signing method")
			}
			keyID, ok := t.Header["kid"].(string)
			if !ok || keyID == "" {
				return nil, errors.New("oauth/googlekeys: missing or invalid kid header")
			}
			kid = keyID
			return g.keys.Get(keyID)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithAudience(g.id),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkewLeeway),
		jwt.WithTimeFunc(g.now),
	)
	if err != nil {
		return nil, kid, err
	}

	return claims, kid, nil
}

func validateClaims(claims *Claims, clientID string, nonce *conceal.Text) error {
	switch claims.Issuer {
	case "accounts.google.com", "https://accounts.google.com":
	default:
		return errors.New("oauth/googlekeys: Google JWT iss is not valid")
	}

	if claims.Subject == "" {
		return errors.New("oauth/googlekeys: Google JWT subject is required")
	}

	if claims.IssuedAt == nil {
		return errors.New("oauth/googlekeys: Google JWT issued-at is required")
	}

	if !claims.EmailVerified {
		return errors.New("oauth/googlekeys: Google email is not verified")
	}

	if claims.AuthorizedParty != "" {
		if claims.AuthorizedParty != clientID {
			return errors.New("oauth/googlekeys: Google JWT authorized party not valid")
		}
	} else if len(claims.Audience) > 1 {
		return errors.New("oauth/googlekeys: Google JWT authorized party is required")
	}

	if claims.Nonce == "" {
		return errors.New("oauth/googlekeys: Google JWT nonce is required")
	}
	if !conceal.New(claims.Nonce).Equal(nonce) {
		return errors.New("oauth/googlekeys: Google JWT nonce is not valid")
	}

	return nil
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
