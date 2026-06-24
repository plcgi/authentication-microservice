package service

import (
	"authservice/internal/email"
	"authservice/internal/geoip"
	jwtsvc "authservice/internal/jwt"
	"authservice/internal/repository/db"
	"authservice/internal/tokens"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"log/slog"
	"math/big"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

const (
	impossibleSpeedKmH   = 900.0
	minTimeBetweenLogins = 60 * time.Second
	maxLoginAttempts     = 5
	loginAttemptsWindows = 30 * time.Minute
)

var (
	ErrNoData                = errors.New("nothing was received")
	ErrInvalidEmail          = errors.New("invalid email")
	ErrPasswordTooShort      = errors.New("password too short")
	ErrEmailAlreadyUsed      = errors.New("email already used")
	ErrCodeNotFoundOrExpired = errors.New("verification code not found or expired")
	ErrInvalidCode           = errors.New("invalid verification code")
	ErrEmailAlreadyVerified  = errors.New("email already verified")
	ErrInvalidCredentials    = errors.New("invalid credentials")
	ErrEmailNotVerified      = errors.New("email not verified")
	ErrInvalidRefreshToken   = errors.New("invalid refresh token")
	ErrInvalidResetToken     = errors.New("invalid reset token")
	ErrSamePassword          = errors.New("new password must be different from the old one")
	ErrTooManyAttempts       = errors.New("too many login attempts, try again later")
)

type AuthService struct {
	queries    *db.Queries
	tokens     tokens.Storer
	mailer     email.Mailer
	jwt        *jwtsvc.Service
	refreshTTL time.Duration
	geo        *geoip.Service
}

// constructor
func NewAuthService(q *db.Queries, t tokens.Storer, m email.Mailer, j *jwtsvc.Service, r time.Duration, g *geoip.Service) *AuthService {
	return &AuthService{
		queries:    q,
		tokens:     t,
		mailer:     m,
		jwt:        j,
		refreshTTL: r,
		geo:        g,
	}
}

func (as *AuthService) RegisterUser(ctx context.Context, email, password string) error {
	if email == "" || password == "" {
		return ErrNoData
	}

	if _, err := mail.ParseAddress(email); err != nil {
		return ErrInvalidEmail
	}

	if len(password) < 8 {
		return ErrPasswordTooShort
	}

	addr := strings.ToLower(strings.TrimSpace(email))

	_, err := as.queries.GetUserByEmail(ctx, addr)
	if err == nil {
		return ErrEmailAlreadyUsed
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	//hashing password
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	userId := uuid.NewString()
	timeNow := time.Now().UTC().Format(time.RFC3339)

	err = as.queries.CreateUser(ctx, db.CreateUserParams{
		ID:            userId,
		Email:         addr,
		PasswordHash:  string(hash),
		EmailVerified: 0,
		CreatedAt:     timeNow,
		UpdatedAt:     timeNow,
	})
	if err != nil {
		return err
	}

	slog.Info("user registered", "user_id", userId, "email", addr)
	return as.sendVerificationEmail(addr)
}

func (as *AuthService) VerifyEmail(ctx context.Context, email, code string) error {
	if email == "" || code == "" {
		return ErrNoData
	}

	emailAddress := strings.ToLower(strings.TrimSpace(email))

	storedCode, ok := as.tokens.Get("verify-email:" + emailAddress)
	if !ok {
		return ErrCodeNotFoundOrExpired
	}
	if storedCode != code {
		return ErrInvalidCode
	}

	user, err := as.queries.GetUserByEmail(ctx, emailAddress)
	if err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if err := as.queries.MarkEmailVerified(ctx, db.MarkEmailVerifiedParams{
		EmailVerified: 1,
		UpdatedAt:     now,
		ID:            user.ID,
	}); err != nil {
		return err
	}

	as.tokens.Delete("verify-email:" + emailAddress)

	slog.Info("email verified", "user_id", user.ID)
	return nil
}

func (as *AuthService) ResendVerificationEmail(ctx context.Context, email string) error {
	if email == "" {
		return ErrNoData
	}

	if _, err := mail.ParseAddress(email); err != nil {
		return ErrInvalidEmail
	}

	addr := strings.ToLower(strings.TrimSpace(email))

	user, err := as.queries.GetUserByEmail(ctx, addr)
	//user doesn't exist
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	if user.EmailVerified == 1 {
		return ErrEmailAlreadyVerified
	}

	return as.sendVerificationEmail(addr)
}

func (as *AuthService) Login(ctx context.Context, email, password, ipAddr string) (string, string, error) {
	if email == "" || password == "" {
		return "", "", ErrNoData
	}

	addr := strings.ToLower(strings.TrimSpace(email))

	loginAttemptsKey := "login-attempts:" + addr
	attempts := 0

	if valueAttempts, ok := as.tokens.Get(loginAttemptsKey); ok {
		attempts, _ = strconv.Atoi(valueAttempts)
	}
	if attempts >= maxLoginAttempts {
		return "", "", ErrTooManyAttempts
	}

	user, err := as.queries.GetUserByEmail(ctx, addr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			as.tokens.Set(loginAttemptsKey, strconv.Itoa(attempts+1), loginAttemptsWindows)
			return "", "", ErrInvalidCredentials
		}
		return "", "", err
	}

	//Verify password using bcrypt to de-hash
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		as.tokens.Set(loginAttemptsKey, strconv.Itoa(attempts+1), loginAttemptsWindows)
		return "", "", ErrInvalidCredentials
	}

	if user.EmailVerified == 0 {
		return "", "", ErrEmailNotVerified
	}

	// resets login attempts counter on successful login
	as.tokens.Delete(loginAttemptsKey)

	// detect impossible travel
	as.recordLogin(ctx, user, ipAddr)

	// simply generate access token
	accessToken, err := as.jwt.SignAccessToken(user.ID)
	if err != nil {
		return "", "", err
	}

	// simply generate refresh token
	refreshToken, err := generateRefreshToken()
	if err != nil {
		return "", "", err
	}

	// saving refresh token in memory associated to the UserID
	as.tokens.Set("refresh:"+refreshToken, user.ID, as.refreshTTL)

	slog.Info("user logged in", "user_id", user.ID, "ip", ipAddr)
	return accessToken, refreshToken, nil
}

func (as *AuthService) Refresh(ctx context.Context, refreshToken string) (string, error) {
	if refreshToken == "" {
		return "", ErrNoData
	}

	//does the refresh token exist in the token store?
	userID, ok := as.tokens.Get("refresh:" + refreshToken)
	if !ok {
		return "", ErrInvalidRefreshToken
	}

	//generate a new access token for the user
	accessToken, err := as.jwt.SignAccessToken(userID)
	if err != nil {
		return "", err
	}

	return accessToken, nil
}

func (as *AuthService) Logout(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return ErrNoData
	}
	as.tokens.Delete("refresh:" + refreshToken)
	return nil
}

func (as *AuthService) RequestPasswordReset(ctx context.Context, email string) error {
	if email == "" {
		return ErrNoData
	}

	if _, err := mail.ParseAddress(email); err != nil {
		return ErrInvalidEmail
	}

	addr := strings.ToLower(strings.TrimSpace(email))

	user, err := as.queries.GetUserByEmail(ctx, addr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// email doesn't exist
			return nil
		}
		return err
	}

	//generate password reset token
	token, err := generateRefreshToken()
	if err != nil {
		return err
	}

	//store in cache for 1 hour
	as.tokens.Set("reset:password:"+token, user.ID, 1*time.Hour)

	body := fmt.Sprintf(
		"To reset your password use this token in the next hour:\n\n%s\n",
		token,
	)

	return as.mailer.Send(addr, "Password reset", body)
}

func (as *AuthService) ResetPassword(ctx context.Context, token, newPassword string) error {
	if token == "" || newPassword == "" {
		return ErrNoData
	}

	if len(newPassword) < 8 {
		return ErrPasswordTooShort
	}

	userID, ok := as.tokens.Get("reset:password:" + token)
	if !ok {
		return ErrInvalidResetToken
	}

	//hashes the new password
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if err := as.queries.UpdatePassword(ctx, db.UpdatePasswordParams{
		PasswordHash: string(hash),
		UpdatedAt:    now,
		ID:           userID,
	}); err != nil {
		return err
	}

	//token is single-use so we delete it
	as.tokens.Delete("reset:password:" + token)

	return nil
}

func (as *AuthService) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if currentPassword == "" || newPassword == "" {
		return ErrNoData
	}

	if len(newPassword) < 8 {
		return ErrPasswordTooShort
	}

	if currentPassword == newPassword {
		return ErrSamePassword
	}

	user, err := as.queries.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(currentPassword)); err != nil {
		return ErrInvalidCredentials
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	slog.Info("password changed", "user_id", userID)

	now := time.Now().UTC().Format(time.RFC3339)
	return as.queries.UpdatePassword(ctx, db.UpdatePasswordParams{
		PasswordHash: string(hash),
		UpdatedAt:    now,
		ID:           userID,
	})
}

func (as *AuthService) sendVerificationEmail(emailAddress string) error {
	code, err := generateCode()
	if err != nil {
		return err
	}

	as.tokens.Set("verify-email:"+emailAddress, code, 15*time.Minute)

	body := fmt.Sprintf(
		"Your verification code is: %s\n\nIt's valid for 15 minutes.",
		code)

	return as.mailer.Send(emailAddress, "Confirm your email!", body)
}

func generateCode() (string, error) {
	// rand.Int returns an integer entre 0 e n-1. crypto/rand package
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	// %06d formats as 6 digits with zeroes to the left if the number is "small" example 349 becomes 000349
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func generateRefreshToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return base64.URLEncoding.EncodeToString(b), nil
}

func (as *AuthService) recordLogin(ctx context.Context, user db.User, ipAddr string) {
	if ipAddr == "" {
		return
	}

	var newLoc geoip.Location
	var hasLoc bool
	if loc, err := as.geo.Lookup(ipAddr); err == nil {
		newLoc = loc
		hasLoc = true
	}

	if hasLoc && user.LastLoginAt.Valid && user.LastLoginLat.Valid && user.LastLoginLon.Valid {
		if lastTime, err := time.Parse(time.RFC3339, user.LastLoginAt.String); err == nil {
			elapsed := time.Since(lastTime)
			if elapsed >= minTimeBetweenLogins {
				distance := geoip.DistanceKm(
					user.LastLoginLat.Float64,
					user.LastLoginLon.Float64,
					newLoc.Lat,
					newLoc.Lon,
				)
				speedKmH := distance / elapsed.Hours()
				if speedKmH > impossibleSpeedKmH {
					as.alertSuspiciousLogin(user, newLoc, elapsed, distance, speedKmH)
				}
			}
		}
	}

	// Update last_login fields in the db
	now := time.Now().UTC().Format(time.RFC3339)
	params := db.UpdateLastLoginParams{
		LastLoginAt: sql.NullString{String: now, Valid: true},
		LastLoginIp: sql.NullString{String: ipAddr, Valid: true},
		UpdatedAt:   now,
		ID:          user.ID,
	}
	if hasLoc {
		params.LastLoginCountry = sql.NullString{String: newLoc.Country, Valid: true}
		params.LastLoginLat = sql.NullFloat64{Float64: newLoc.Lat, Valid: true}
		params.LastLoginLon = sql.NullFloat64{Float64: newLoc.Lon, Valid: true}
	}

	_ = as.queries.UpdateLastLogin(ctx, params)
}

// sends email to user if the login is suspicious (impossible travel)
func (as *AuthService) alertSuspiciousLogin(
	user db.User,
	newLoc geoip.Location,
	elapsed time.Duration,
	distanceKm, speedKmH float64,
) {
	slog.Warn("suspicious login detected",
		"user_id", user.ID,
		"email", user.Email,
		"distance_km", distanceKm,
		"elapsed", elapsed.Round(time.Second),
		"speed_kmh", speedKmH,
		"from_country", user.LastLoginCountry.String,
		"to_country", newLoc.Country,
	)

	body := fmt.Sprintf(
		"We detected a login from a suspicious location:\n\n"+
			"New login at: %s (lat %.4f, lon %.4f)\n"+
			"If this wasn't you, please reset your password immediately.",
		newLoc.Country,
		newLoc.Lat, newLoc.Lon,
	)

	go func() {
		_ = as.mailer.Send(user.Email, "Suspicious login detected", body)
	}()
}

func (as *AuthService) GetUserByID(ctx context.Context, id string) (db.User, error) {
	return as.queries.GetUserByID(ctx, id)
}
