package security

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// The library is known under any major version of its module.
func TestJWTParseValidationKnowsMajorVersions(t *testing.T) {
	for _, importPath := range []string{
		"github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5",
		"github.com/dgrijalva/jwt-go", "github.com/dgrijalva/jwt-go/v4", "github.com/form3tech-oss/jwt-go",
	} {
		code := "package auth\n\nimport \"" + importPath + "\"\n\n" + `func parse(value, secret string) (*jwt.Token, error) {
	return jwt.Parse(value, func(token *jwt.Token) (any, error) { return []byte(secret), nil })
}
`
		assert.Equal(t, []int{6}, ruleLines(t, NewJWTParseValidationRule(), code), importPath)
	}
}

// A key function that returns the key without looking at the algorithm the
// token names lets the token choose how it is verified.
func TestJWTParseValidationReportsUncheckedAlgorithm(t *testing.T) {
	code := `package auth

import (
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct{ jwt.RegisteredClaims }

func parseCookie(value, secret string) (*Claims, error) {
	claims := &Claims{}
	_, err := jwt.ParseWithClaims(value, claims, func(token *jwt.Token) (any, error) {
		return []byte(secret), nil
	})
	return claims, err
}

func parseChecked(value, secret string) (*jwt.Token, error) {
	return jwt.Parse(value, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", token.Header["alg"])
		}
		return []byte(secret), nil
	})
}

func parseWithOption(value, secret string) (*jwt.Token, error) {
	return jwt.Parse(value, func(*jwt.Token) (any, error) { return []byte(secret), nil },
		jwt.WithValidMethods([]string{"HS256"}))
}

func parseWithParser(value, secret string) (*jwt.Token, error) {
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	return parser.Parse(value, func(*jwt.Token) (any, error) { return []byte(secret), nil })
}

type verifier struct{ secret string }

func (v *verifier) keyFor(token *jwt.Token) (any, error) {
	if token.Method != jwt.SigningMethodHS256 {
		return nil, fmt.Errorf("unexpected signing method")
	}
	return []byte(v.secret), nil
}

func (v *verifier) parse(value string) (*jwt.Token, error) {
	return jwt.Parse(value, func(token *jwt.Token) (any, error) { return v.keyFor(token) })
}

func (v *verifier) parseByMethodValue(value string) (*jwt.Token, error) {
	return jwt.Parse(value, v.keyFor)
}

func (v *verifier) parseByUnknown(value string, keyfunc jwt.Keyfunc) (*jwt.Token, error) {
	return jwt.Parse(value, keyfunc)
}
`
	assert.Equal(t, []int{13}, ruleLines(t, NewJWTParseValidationRule(), code))
}

// A key taken from an identity provider's key set verifies every token the
// provider signs, for any application: without the issuer and the audience a
// token issued for someone else passes. The key set may be fetched anywhere
// in the file and handed to the function that parses; a shared secret of the
// application is not from a key set.
func TestJWTParseValidationReportsKeySetWithoutIssuerAudience(t *testing.T) {
	code := `package auth

import (
	"errors"
	"fmt"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type verifier struct{ keys map[string]any; issuer string }

func (v *verifier) parse(tokenString, kid string) (*jwtlib.RegisteredClaims, error) {
	claims := &jwtlib.RegisteredClaims{}
	_, err := jwtlib.ParseWithClaims(tokenString, claims, func(token *jwtlib.Token) (any, error) {
		if _, ok := token.Method.(*jwtlib.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return v.keys[kid], nil
	})
	return claims, err
}

func (v *verifier) parseChecked(tokenString, kid string) (*jwtlib.RegisteredClaims, error) {
	claims := &jwtlib.RegisteredClaims{}
	_, err := jwtlib.ParseWithClaims(tokenString, claims, func(token *jwtlib.Token) (any, error) {
		return v.keys[kid], nil
	}, jwtlib.WithValidMethods([]string{"ES256"}), jwtlib.WithIssuer(v.issuer), jwtlib.WithAudience("authenticated"), jwtlib.WithExpirationRequired())
	return claims, err
}

func (v *verifier) parseSession(tokenString, secret string) (*jwtlib.Token, error) {
	return jwtlib.Parse(tokenString, func(token *jwtlib.Token) (any, error) {
		if _, ok := token.Method.(*jwtlib.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return []byte(secret), nil
	})
}
`
	assert.Equal(t, []int{14}, ruleLines(t, NewJWTParseValidationRule(), code))

	compared := `package auth

import (
	"errors"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type verifier struct{ keys map[string]any; issuer string }

func (v *verifier) parseThenCompare(tokenString string) (*jwtlib.RegisteredClaims, error) {
	claims := &jwtlib.RegisteredClaims{}
	_, err := jwtlib.ParseWithClaims(tokenString, claims, func(token *jwtlib.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return v.keys[kid], nil
	}, jwtlib.WithValidMethods([]string{"ES256"}), jwtlib.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if claims.Issuer != v.issuer {
		return nil, errors.New("issuer")
	}
	return claims, nil
}
`
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), compared))

	helper := `package auth

import (
	"crypto/ecdsa"
	"fmt"

	"github.com/golang-jwt/jwt/v4"
)

type keySetResponse struct{ Keys []map[string]string }

func verifyWithKey(tokenString string, publicKey *ecdsa.PublicKey) (*jwt.RegisteredClaims, error) {
	claims := &jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return publicKey, nil
	})
	return claims, err
}
`
	assert.Equal(t, []int{14}, ruleLines(t, NewJWTParseValidationRule(), helper))
}

// The library checks exp only when the token has one: a token of an identity
// provider without exp verifies forever. jwt.WithExpirationRequired, or a look
// at the claims' expiry after parsing, closes it.
func TestJWTParseValidationReportsKeySetWithoutRequiredExpiry(t *testing.T) {
	code := `package auth

import (
	"errors"

	"github.com/golang-jwt/jwt/v4"
)

type verifier struct{ keys map[string]any; issuer string }

func (v *verifier) parse(tokenString, kid string) (*jwt.RegisteredClaims, error) {
	claims := &jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return v.keys[kid], nil
	})
	if err != nil {
		return nil, err
	}
	if claims.Issuer != v.issuer {
		return nil, errors.New("issuer")
	}
	return claims, nil
}
`
	assert.Equal(t, []int{13}, ruleLines(t, NewJWTParseValidationRule(), code))

	checked := strings.Replace(code, "\tif claims.Issuer != v.issuer {", "\tif claims.ExpiresAt == nil {\n\t\treturn nil, errors.New(\"no exp\")\n\t}\n\tif claims.Issuer != v.issuer {", 1)
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), checked))

	session := `package auth

import (
	"errors"

	"github.com/golang-jwt/jwt/v4"
)

func parseSession(tokenString, secret string) (*jwt.Token, error) {
	return jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secret), nil
	})
}
`
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), session))
}

// Claims that say which kind of token they are — access or refresh — are
// read by a refresh without looking at the kind: an access token refreshes
// the session.
func TestJWTTokenTypeUnchecked(t *testing.T) {
	places := rulestest.ProjectRulePlaces(t, NewJWTTokenTypeRule(), map[string]string{
		"claims.go": `package auth

type RegisteredClaims struct{ Subject string }

type SessionClaims struct {
	RegisteredClaims
	UserID    string
	TokenType string
}

type Result struct{ Data *SessionClaims }

type Validator interface{ Validate(token string) (*Result, error) }
`,
		"manager.go": `package auth

import "errors"

type Manager struct{ validator Validator }

func (m *Manager) RefreshTokens(refreshToken string) (string, error) {
	result, err := m.validator.Validate(refreshToken)
	if err != nil {
		return "", err
	}
	claims := result.Data
	return claims.UserID, nil
}

func (m *Manager) RefreshChecked(refreshToken string) (string, error) {
	result, err := m.validator.Validate(refreshToken)
	if err != nil {
		return "", err
	}
	claims := result.Data
	if claims.TokenType != "refresh" {
		return "", errors.New("not a refresh token")
	}
	return claims.UserID, nil
}

func (m *Manager) UserOf(token string) (string, error) {
	result, err := m.validator.Validate(token)
	if err != nil {
		return "", err
	}
	return result.Data.UserID, nil
}
`,
	})
	assert.Equal(t, []string{"manager.go:12"}, places)
}

// A parser is what the variable holds at the parse, and each one it may hold
// has to pin the method.
func TestJWTParseValidation_ParserVariable(t *testing.T) {
	const head = `package p
import "github.com/golang-jwt/jwt/v5"
func key(*jwt.Token) (any, error) { return []byte("k"), nil }
func f(raw string, strict bool) {
`
	const pinned, open = `jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))`, `jwt.NewParser()`
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), head+"p := "+open+"\np = "+pinned+"\np.Parse(raw, key)\n}"))
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), head+"p := "+pinned+"\np.Parse(raw, key)\np = "+open+"\n_ = p\n}"))
	assert.Equal(t, []int{7}, ruleLines(t, NewJWTParseValidationRule(), head+"p := "+open+"\nq := p\nq.Parse(raw, key)\n}"))
	assert.Empty(t, ruleLines(t, NewJWTParseValidationRule(), head+"p := "+pinned+"\nq := p\nq.Parse(raw, key)\n}"))
	assert.Equal(t, []int{7}, ruleLines(t, NewJWTParseValidationRule(), head+"p := "+open+"\nif strict { p = "+pinned+" }\np.Parse(raw, key)\n}"))
}
