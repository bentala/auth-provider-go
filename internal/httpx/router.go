package httpx

import (
	"net/http"

	"github.com/bentala/auth-provider-go/internal/config"
	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/redis/go-redis/v9"
)

type Deps struct {
	Cfg      *config.Config
	Repos    *repo.Repos
	Services *service.Services
	Redis    *redis.Client
}

func NewRouter(deps Deps) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(deps.Cfg.AuthCodeTTL))

	admin := NewAdminHandler(deps)
	user := NewUserHandler(deps)
	oidc := NewOIDCHandler(deps)
	openapi := NewOpenAPIHandler(deps)

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	r.Get("/openapi.json", openapi.ServeJSON)
	r.Get("/docs", openapi.ServeDocs)

	r.Route("/admin", func(r chi.Router) {
		r.Post("/realms", admin.CreateRealm)
		r.Route("/realms/{realmKey}", func(r chi.Router) {
			r.Use(realmMiddleware(deps.Repos))
			r.Post("/clients", admin.CreateClient)
			r.Post("/roles", admin.CreateRole)
			r.Get("/users", admin.ListUsers)
			r.Post("/users/{userID}/roles", admin.AssignRole)
		})
	})

	r.Route("/realms/{realmKey}", func(r chi.Router) {
		r.Use(realmMiddleware(deps.Repos))

		r.Get("/.well-known/openid-configuration", oidc.Discovery)
		r.Get("/protocol/openid-connect/certs", oidc.JWKS)
		r.Get("/protocol/openid-connect/userinfo", jwtAuthMiddleware(deps.Services.OIDC), oidc.UserInfo)

		r.Get("/protocol/openid-connect/auth", jwtAuthMiddleware(deps.Services.OIDC), oidc.Authorize)
		r.Post("/protocol/openid-connect/token", rateLimitMiddleware(deps.Redis, "token"), oidc.Token)

		r.Post("/users/register", user.Register)
		r.Post("/users/login", rateLimitMiddleware(deps.Redis, "login"), user.Login)
		r.Post("/users/reset-password/request", rateLimitMiddleware(deps.Redis, "reset_request"), user.RequestResetPassword)
		r.Post("/users/reset-password/confirm", rateLimitMiddleware(deps.Redis, "reset_confirm"), user.ConfirmResetPassword)

		r.Route("/me", func(r chi.Router) {
			r.Use(jwtAuthMiddleware(deps.Services.OIDC))
			r.Get("/", user.Me)
			r.Put("/", user.UpdateProfile)
		})

		r.Get("/branding", oidc.Branding)
	})

	return r
}
