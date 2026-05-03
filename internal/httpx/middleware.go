package httpx

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/bentala/auth-provider-go/internal/iam/model"
	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
)

type ctxKey string

const (
	ctxRealmKey  ctxKey = "realm"
	ctxClaimsKey ctxKey = "claims"
)

func realmFromCtx(ctx context.Context) *model.Realm {
	v := ctx.Value(ctxRealmKey)
	if v == nil {
		return nil
	}
	realm, _ := v.(*model.Realm)
	return realm
}

func claimsFromCtx(ctx context.Context) map[string]interface{} {
	v := ctx.Value(ctxClaimsKey)
	if v == nil {
		return nil
	}
	claims, _ := v.(map[string]interface{})
	return claims
}

func realmMiddleware(repos *repo.Repos) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := chi.URLParam(r, "realmKey")
			realm, err := repos.Realm.GetByKey(r.Context(), key)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
				return
			}
			ctx := context.WithValue(r.Context(), ctxRealmKey, realm)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func jwtAuthMiddleware(oidc *service.OIDCService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "missing_bearer_token"})
				return
			}
			raw := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			claims, err := oidc.VerifyJWT(raw)
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_token"})
				return
			}
			ctx := context.WithValue(r.Context(), ctxClaimsKey, map[string]interface{}(claims))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func requireRole(roleID string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := claimsFromCtx(r.Context())
			if claims == nil {
				writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
				return
			}
			rolesAny, ok := claims["roles"].(map[string]interface{})
			if !ok {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{"error": "forbidden"})
				return
			}
			realmRoles, _ := rolesAny["realm"].([]interface{})
			for _, v := range realmRoles {
				if s, ok := v.(string); ok && s == roleID {
					next.ServeHTTP(w, r)
					return
				}
			}
			writeJSON(w, http.StatusForbidden, map[string]interface{}{"error": "forbidden"})
		})
	}
}

func rateLimitMiddleware(rdb *redis.Client, action string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rdb == nil {
				next.ServeHTTP(w, r)
				return
			}
			ip := clientIP(r)
			realmKey := chi.URLParam(r, "realmKey")
			key := "rl:" + action + ":" + realmKey + ":" + ip

			ctx, cancel := context.WithTimeout(r.Context(), 150*time.Millisecond)
			defer cancel()

			pipe := rdb.TxPipeline()
			incr := pipe.Incr(ctx, key)
			pipe.Expire(ctx, key, time.Minute)
			_, err := pipe.Exec(ctx)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			if incr.Val() > 20 {
				writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{"error": "rate_limited"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

