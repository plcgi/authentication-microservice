package controllers

import (
	"authservice/internal/middleware"
	"authservice/internal/service"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
)

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type verifyEmailRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type resendVerificationEmailRequest struct {
	Email string `json:"email"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type refreshResponse struct {
	AccessToken string `json:"access_token"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type forgotPasswordRequest struct {
	Email string `json:"email"`
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type meResponse struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type AuthController struct {
	auth *service.AuthService
}

// put functions from this controller in a specific router
func (h *AuthController) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /registerUser", h.handleRegisterUser)
	mux.HandleFunc("POST /verifyEmail", h.handleVerifyEmail)
	mux.HandleFunc("POST /resendVerificationEmail", h.handleResendVerificationEmail)
	mux.HandleFunc("POST /login", h.handleLogin)
	mux.HandleFunc("POST /refresh", h.handleRefresh)
	mux.HandleFunc("POST /logout", h.handleLogout)
	mux.HandleFunc("POST /forgotPassword", h.handleForgotPassword)
	mux.HandleFunc("POST /resetPassword", h.handleResetPassword)
}

func NewAuthController(auth *service.AuthService) *AuthController {
	return &AuthController{auth}
}

func (ac *AuthController) handleRegisterUser(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	decodeErr := json.NewDecoder(r.Body).Decode(&req)
	if decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	registerErr := ac.auth.RegisterUser(r.Context(), req.Email, req.Password)
	if registerErr != nil {
		switch {
		case errors.Is(registerErr, service.ErrNoData),
			errors.Is(registerErr, service.ErrInvalidEmail),
			errors.Is(registerErr, service.ErrPasswordTooShort):
			writeError(w, http.StatusBadRequest, registerErr.Error())
		case errors.Is(registerErr, service.ErrEmailAlreadyUsed):
			writeError(w, http.StatusConflict, registerErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "User registered successfully! Please check your email for the verification code",
	})

}

func (ac *AuthController) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req verifyEmailRequest
	decodeErr := json.NewDecoder(r.Body).Decode(&req)
	if decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	verifyEmailErr := ac.auth.VerifyEmail(r.Context(), req.Email, req.Code)
	if verifyEmailErr != nil {
		switch {
		case errors.Is(verifyEmailErr, service.ErrNoData):
			writeError(w, http.StatusBadRequest, verifyEmailErr.Error())
		case errors.Is(verifyEmailErr, service.ErrCodeNotFoundOrExpired),
			errors.Is(verifyEmailErr, service.ErrInvalidCode):
			writeError(w, http.StatusUnauthorized, verifyEmailErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Email verified successfully!",
	})
}

func (ac *AuthController) handleResendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	var req resendVerificationEmailRequest
	decodeErr := json.NewDecoder(r.Body).Decode(&req)
	if decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	resendVerificationEmailErr := ac.auth.ResendVerificationEmail(r.Context(), req.Email)
	if resendVerificationEmailErr != nil {
		switch {
		case errors.Is(resendVerificationEmailErr, service.ErrNoData),
			errors.Is(resendVerificationEmailErr, service.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, resendVerificationEmailErr.Error())
		case errors.Is(resendVerificationEmailErr, service.ErrEmailAlreadyVerified):
			writeError(w, http.StatusConflict, resendVerificationEmailErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "New verification email sent!",
	})
}

func (ac *AuthController) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	decodeErr := json.NewDecoder(r.Body).Decode(&req)
	if decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	ip := extractIP(r)

	accessToken, refreshToken, loginErr := ac.auth.Login(r.Context(), req.Email, req.Password, ip)
	if loginErr != nil {
		switch {
		case errors.Is(loginErr, service.ErrNoData):
			writeError(w, http.StatusBadRequest, loginErr.Error())
		case errors.Is(loginErr, service.ErrInvalidCredentials):
			writeError(w, http.StatusUnauthorized, loginErr.Error())
		case errors.Is(loginErr, service.ErrEmailNotVerified):
			writeError(w, http.StatusForbidden, loginErr.Error())
		case errors.Is(loginErr, service.ErrTooManyAttempts):
			writeError(w, http.StatusTooManyRequests, loginErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(loginResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	})
}

func (ac *AuthController) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	acessToken, refreshErr := ac.auth.Refresh(r.Context(), req.RefreshToken)
	if refreshErr != nil {
		switch {
		case errors.Is(refreshErr, service.ErrNoData):
			writeError(w, http.StatusBadRequest, refreshErr.Error())
		case errors.Is(refreshErr, service.ErrInvalidRefreshToken):
			writeError(w, http.StatusUnauthorized, refreshErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(refreshResponse{AccessToken: acessToken})
}

func (ac *AuthController) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if logoutErr := ac.auth.Logout(r.Context(), req.RefreshToken); logoutErr != nil {
		if errors.Is(logoutErr, service.ErrNoData) {
			writeError(w, http.StatusBadRequest, logoutErr.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (ac *AuthController) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req forgotPasswordRequest
	if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	forgotErr := ac.auth.RequestPasswordReset(r.Context(), req.Email)
	if forgotErr != nil {
		switch {
		case errors.Is(forgotErr, service.ErrNoData),
			errors.Is(forgotErr, service.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, forgotErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "If the email exists, a password reset link has been sent",
	})
}

func (ac *AuthController) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetPasswordRequest
	if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	resetErr := ac.auth.ResetPassword(r.Context(), req.Token, req.NewPassword)
	if resetErr != nil {
		switch {
		case errors.Is(resetErr, service.ErrNoData),
			errors.Is(resetErr, service.ErrPasswordTooShort):
			writeError(w, http.StatusBadRequest, resetErr.Error())
		case errors.Is(resetErr, service.ErrInvalidResetToken):
			writeError(w, http.StatusUnauthorized, resetErr.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Password reset successfully",
	})
}

func (ac *AuthController) HandleMe(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing user context")
		return
	}

	user, err := ac.auth.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(meResponse{
		ID:    user.ID,
		Email: user.Email,
	})
}

func (ac *AuthController) HandleChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing user context")
		return
	}

	var req changePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	err := ac.auth.ChangePassword(r.Context(), userID, req.OldPassword, req.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrNoData),
			errors.Is(err, service.ErrPasswordTooShort),
			errors.Is(err, service.ErrSamePassword):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, service.ErrInvalidCredentials):
			writeError(w, http.StatusUnauthorized, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Password changed successfully",
	})
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if idx := strings.Index(xff, ","); idx > 0 {
			return strings.TrimSpace(xff[:idx])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errorResponse{Error: message})
}
