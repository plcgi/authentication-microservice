package config

import (
	"github.com/joho/godotenv"
	"log"
	"os"
)

type Config struct {
	Port        string
	DatabaseURL string
	JWTSecret   string
}

func Load() *Config {
	_ = godotenv.Load()

	port := getEnv("PORT", "8080")
	databaseUrl := getEnv("DATABASE_URL", "./auth.db")
	jwtSecret := mustGetEnv("JWT_SECRET")
	return &Config{Port: port, DatabaseURL: databaseUrl, JWTSecret: jwtSecret}
}

// Check if the ENV variable exists, if not just default to the fallback
func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

// Check ENV mandatory variables
func mustGetEnv(key string) string {
	if value, exists := os.LookupEnv(key); exists && value != "" {
		return value
	}
	log.Fatalf("required environment variable %s is not set", key)
	return ""
}
