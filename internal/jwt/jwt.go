package jwt

import (
	"errors"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

var ErrInvalidToken = errors.New("invalid token")

// Service is responsible for signing and verifiying the jwts
type Service struct {
	secret    []byte
	accessTTL time.Duration
}

// NewService receives the secret and the lifetime of the access tokens
func NewService(secret string, accessTTL time.Duration) *Service {
	return &Service{
		secret:    []byte(secret),
		accessTTL: accessTTL,
	}
}

// SignAccessToken creates a new JWT for a user, valid for the lifetime accessTTL
func (s *Service) SignAccessToken(userID string) (string, error) {
	now := time.Now()
	claims := jwtlib.RegisteredClaims{
		Subject:   userID,
		IssuedAt:  jwtlib.NewNumericDate(now),
		ExpiresAt: jwtlib.NewNumericDate(now.Add(s.accessTTL)),
	}

	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, claims)
	return token.SignedString(s.secret)
}

// VerifyAccessToken validates a JWT and returns the user id or returns ErrInvalidToken
func (s *Service) VerifyAccessToken(tokenString string) (string, error) {
	var claims jwtlib.RegisteredClaims

	_, err := jwtlib.ParseWithClaims(tokenString, &claims, func(t *jwtlib.Token) (interface{}, error) {
		// Confirms the correct algorithm
		if _, ok := t.Method.(*jwtlib.SigningMethodHMAC); !ok {
			return nil, ErrInvalidToken
		}
		return s.secret, nil
	})
	if err != nil {
		return "", ErrInvalidToken
	}

	return claims.Subject, nil
}
