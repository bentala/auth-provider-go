package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"strconv"
	"time"
)

type Config struct {
	HTTPAddr    string
	PublicURL   string
	PostgresDSN string

	RedisAddr     string
	RedisPassword string
	RedisDB       int

	JWTKeyID         string
	JWTPrivateKeyPEM string
	JWTPublicKeyPEM  string

	AccessTokenTTL  time.Duration
	IDTokenTTL      time.Duration
	RefreshTokenTTL time.Duration
	AuthCodeTTL     time.Duration
}

func Load() (*Config, error) {
	redisDB, err := atoi(getenv("REDIS_DB", "0"))
	if err != nil {
		return nil, err
	}

	accessTTLSeconds, err := atoi(getenv("ACCESS_TOKEN_TTL_SECONDS", "900"))
	if err != nil {
		return nil, err
	}
	idTTLSeconds, err := atoi(getenv("ID_TOKEN_TTL_SECONDS", "900"))
	if err != nil {
		return nil, err
	}
	refreshTTLSeconds, err := atoi(getenv("REFRESH_TOKEN_TTL_SECONDS", "2592000"))
	if err != nil {
		return nil, err
	}
	codeTTLSeconds, err := atoi(getenv("AUTH_CODE_TTL_SECONDS", "300"))
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		HTTPAddr:    getenv("HTTP_ADDR", ":8080"),
		PublicURL:   getenv("PUBLIC_URL", "http://localhost:8080"),
		PostgresDSN: os.Getenv("POSTGRES_DSN"),

		RedisAddr:     getenv("REDIS_ADDR", "localhost:6379"),
		RedisPassword: os.Getenv("REDIS_PASSWORD"),
		RedisDB:       redisDB,

		JWTKeyID:         getenv("JWT_KID", "default"),
		JWTPrivateKeyPEM: os.Getenv("JWT_PRIVATE_KEY_PEM"),
		JWTPublicKeyPEM:  os.Getenv("JWT_PUBLIC_KEY_PEM"),

		AccessTokenTTL:  time.Duration(accessTTLSeconds) * time.Second,
		IDTokenTTL:      time.Duration(idTTLSeconds) * time.Second,
		RefreshTokenTTL: time.Duration(refreshTTLSeconds) * time.Second,
		AuthCodeTTL:     time.Duration(codeTTLSeconds) * time.Second,
	}

	if cfg.PostgresDSN == "" {
		return nil, ErrMissing("POSTGRES_DSN")
	}

	if cfg.JWTPrivateKeyPEM == "" || cfg.JWTPublicKeyPEM == "" {
		priv, pub, err := generateDevRSAKeypairPEM()
		if err != nil {
			return nil, err
		}
		cfg.JWTPrivateKeyPEM = priv
		cfg.JWTPublicKeyPEM = pub
	}

	return cfg, nil
}

func getenv(key, def string) string {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	return v
}

func atoi(s string) (int, error) {
	return strconv.Atoi(s)
}

type ErrMissing string

func (e ErrMissing) Error() string { return string(e) + " is required" }

func randomURLSafeSecret(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	_, err := rand.Read(buf)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

