package main

import (
	"authservice/internal/config"
	"authservice/internal/controllers"
	"authservice/internal/email"
	"authservice/internal/geoip"
	jwtsvc "authservice/internal/jwt"
	"authservice/internal/middleware"
	"authservice/internal/repository/db"
	"authservice/internal/service"
	"authservice/internal/tokens"
	"context"
	"database/sql"
	"fmt"
	"log"
	"log/slog"
	_ "modernc.org/sqlite"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "OK")
}

func main() {
	cfg := config.Load()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	sqlConn, err := sql.Open("sqlite", cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer sqlConn.Close()

	if err := sqlConn.Ping(); err != nil {
		log.Fatal(err)
	}
	slog.Info("database connected to", "url", cfg.DatabaseURL)

	queries := db.New(sqlConn)

	//implementations of dependencies
	tokenStore := tokens.NewMemoryStore()
	mailer := email.NewFileMail("./tmp/emails")
	jwtservice := jwtsvc.NewService(cfg.JWTSecret, 15*time.Minute)

	geoService, err := geoip.NewService("./geo/GeoLite2-City.mmdb")
	if err != nil {
		log.Fatal(err)
	}
	defer geoService.Close()

	authService := service.NewAuthService(queries, tokenStore, mailer, jwtservice, 30*24*time.Hour, geoService)

	authController := controllers.NewAuthController(authService)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", healthHandler)

	//middleware protected routes
	authMiddleWare := middleware.RequireAuth(jwtservice)
	protectedMux := http.NewServeMux()
	protectedMux.HandleFunc("GET /me", authController.HandleMe)
	protectedMux.HandleFunc("POST /changePassword", authController.HandleChangePassword)

	mux.Handle("/", authMiddleWare(protectedMux))

	authController.RegisterRoutes(mux)

	server := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: mux,
	}

	go func() {
		slog.Info("server starting", "port", cfg.Port)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	slog.Info("shutting down server...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
	}
	slog.Info("server stopped")
}

func startServer() {

}
