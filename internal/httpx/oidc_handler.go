package httpx

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bentala/auth-provider-go/internal/iam/model"
	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type OIDCHandler struct {
	repos       *repo.Repos
	svc         *service.Services
	authCodeTTL time.Duration
}

func NewOIDCHandler(deps Deps) *OIDCHandler {
	return &OIDCHandler{repos: deps.Repos, svc: deps.Services, authCodeTTL: deps.Cfg.AuthCodeTTL}
}

func (h *OIDCHandler) Discovery(w http.ResponseWriter, r *http.Request) {
	realmKey := chi.URLParam(r, "realmKey")
	issuer := h.svc.OIDC.Issuer(realmKey)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/protocol/openid-connect/auth",
		"token_endpoint":                        issuer + "/protocol/openid-connect/token",
		"userinfo_endpoint":                     issuer + "/protocol/openid-connect/userinfo",
		"jwks_uri":                              issuer + "/protocol/openid-connect/certs",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256", "plain"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
	})
}

func (h *OIDCHandler) JWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.svc.OIDC.JWKS())
}

func (h *OIDCHandler) Branding(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logoUrl":    realm.Branding.LogoURL,
		"primaryHex": realm.Branding.PrimaryHex,
	})
}

func (h *OIDCHandler) UserInfo(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	claims := claimsFromCtx(r.Context())
	if realm == nil || claims == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
		return
	}
	sub, _ := claims["sub"].(string)
	userID, err := uuid.Parse(sub)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
		return
	}
	u, err := h.repos.User.GetByID(r.Context(), realm.ID, userID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"sub":                u.ID.String(),
		"email":              u.Email,
		"preferred_username": u.Username,
		"given_name":         u.FirstName,
		"family_name":        u.LastName,
	})
}

func (h *OIDCHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	claims := claimsFromCtx(r.Context())
	if realm == nil || claims == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "login_required"})
		return
	}
	realmKey := chi.URLParam(r, "realmKey")

	q := r.URL.Query()
	responseType := q.Get("response_type")
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	scope := q.Get("scope")
	state := q.Get("state")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	if codeChallengeMethod == "" {
		codeChallengeMethod = "S256"
	}

	if responseType != "code" || clientID == "" || redirectURI == "" || codeChallenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}

	client, err := h.repos.Client.GetByClientID(r.Context(), realm.ID, clientID)
	if err != nil || !client.Enabled {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "unauthorized_client"})
		return
	}
	if !redirectURIAllowed(client, redirectURI) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_redirect_uri"})
		return
	}

	sub, _ := claims["sub"].(string)
	userID, err := uuid.Parse(sub)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "login_required"})
		return
	}
	user, err := h.repos.User.GetByID(r.Context(), realm.ID, userID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "login_required"})
		return
	}

	scopes := strings.Fields(scope)
	if !contains(scopes, "openid") {
		scopes = append(scopes, "openid")
	}

	code, err := h.svc.OIDC.CreateAuthCode(r.Context(), realm, client, user, redirectURI, scopes, nonce, codeChallenge, codeChallengeMethod, h.authCodeTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": "server_error"})
		return
	}

	u, err := url.Parse(redirectURI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_redirect_uri"})
		return
	}
	values := u.Query()
	values.Set("code", code)
	if state != "" {
		values.Set("state", state)
	}
	u.RawQuery = values.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *OIDCHandler) Token(w http.ResponseWriter, r *http.Request) {
	realmKey := chi.URLParam(r, "realmKey")
	realm := realmFromCtx(r.Context())
	if realm == nil || realm.Key != realmKey {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}

	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	grantType := r.Form.Get("grant_type")
	clientID := r.Form.Get("client_id")
	clientSecret := r.Form.Get("client_secret")

	if clientID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_client"})
		return
	}
	client, err := h.repos.Client.GetByClientID(r.Context(), realm.ID, clientID)
	if err != nil || !client.Enabled {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_client"})
		return
	}
	if clientSecret != "" {
		if bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(clientSecret)) != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_client"})
			return
		}
	}

	switch grantType {
	case "authorization_code":
		code := r.Form.Get("code")
		redirectURI := r.Form.Get("redirect_uri")
		codeVerifier := r.Form.Get("code_verifier")
		if code == "" || redirectURI == "" || codeVerifier == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
			return
		}
		tokens, err := h.svc.OIDC.ExchangeAuthCode(r.Context(), realmKey, realm, client, code, redirectURI, codeVerifier)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_grant"})
			return
		}
		writeJSON(w, http.StatusOK, tokens)
	case "refresh_token":
		refresh := r.Form.Get("refresh_token")
		if refresh == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
			return
		}
		tokens, err := h.svc.OIDC.Refresh(r.Context(), realmKey, realm, client, refresh)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_grant"})
			return
		}
		writeJSON(w, http.StatusOK, tokens)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "unsupported_grant_type"})
	}
}

func redirectURIAllowed(client *model.Client, redirectURI string) bool {
	for _, line := range strings.Split(client.RedirectURIs, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.TrimSpace(line) == redirectURI {
			return true
		}
	}
	return false
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
