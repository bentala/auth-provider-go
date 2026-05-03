package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bentala/auth-provider-go/internal/config"
	"github.com/bentala/auth-provider-go/internal/httpx"
	"github.com/bentala/auth-provider-go/internal/iam/migrate"
	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/bentala/auth-provider-go/internal/infra/postgres"
	"github.com/bentala/auth-provider-go/internal/infra/redisx"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	pg, err := postgres.Open(cfg.PostgresDSN)
	if err != nil {
		log.Fatalf("postgres error: %v", err)
	}

	if err := migrate.AutoMigrate(pg.Gorm); err != nil {
		log.Fatalf("migrate error: %v", err)
	}

	repos := repo.New(pg.Gorm)
	svcs, err := service.New(cfg, repos)
	if err != nil {
		log.Fatalf("service error: %v", err)
	}

	rdb, err := redisx.New(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB)
	if err != nil {
		log.Printf("redis not available, rate limiting disabled: %v", err)
		rdb = nil
	}

	handler := httpx.NewRouter(httpx.Deps{
		Cfg:      cfg,
		Repos:    repos,
		Services: svcs,
		Redis:    rdb,
	})

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("auth-provider listening on %s", cfg.HTTPAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	waitForShutdown(server)
}

func waitForShutdown(server *http.Server) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_ = server.Shutdown(ctx)
}

