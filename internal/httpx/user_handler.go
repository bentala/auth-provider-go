package httpx

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type UserHandler struct {
	svc   *service.Services
	repos *repo.Repos
}

func NewUserHandler(deps Deps) *UserHandler {
	return &UserHandler{svc: deps.Services, repos: deps.Repos}
}

type registerReq struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *UserHandler) Register(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	var req registerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	if strings.TrimSpace(req.Email) == "" || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	u, err := h.svc.User.Register(r.Context(), realm, req.Email, req.Username, req.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "register_failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":       u.ID.String(),
		"email":    u.Email,
		"username": u.Username,
	})
}

type loginReq struct {
	Login    string   `json:"login"`
	Password string   `json:"password"`
	ClientID string   `json:"clientId"`
	Scopes   []string `json:"scopes"`
}

func (h *UserHandler) Login(w http.ResponseWriter, r *http.Request) {
	realmKey := chi.URLParam(r, "realmKey")
	realm := realmFromCtx(r.Context())
	if realm == nil || realm.Key != realmKey {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	req.Login = strings.TrimSpace(req.Login)
	req.ClientID = strings.TrimSpace(req.ClientID)
	if req.Login == "" || req.Password == "" || req.ClientID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}

	client, err := h.repos.Client.GetByClientID(r.Context(), realm.ID, req.ClientID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_client"})
		return
	}

	user, err := h.svc.User.Login(r.Context(), realm, req.Login, req.Password)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_credentials"})
		return
	}

	tokens, err := h.svc.OIDC.IssueTokens(r.Context(), realmKey, realm, client, user, req.Scopes, "")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": "token_issue_failed"})
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (h *UserHandler) Me(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	claims := claimsFromCtx(r.Context())
	sub, _ := claims["sub"].(string)
	userID, err := uuid.Parse(sub)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_token"})
		return
	}
	u, err := h.repos.User.GetByID(r.Context(), realm.ID, userID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_token"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": "read_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":        u.ID.String(),
		"email":     u.Email,
		"username":  u.Username,
		"firstName": u.FirstName,
		"lastName":  u.LastName,
	})
}

type updateProfileReq struct {
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
}

func (h *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	claims := claimsFromCtx(r.Context())
	sub, _ := claims["sub"].(string)
	userID, err := uuid.Parse(sub)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"error": "invalid_token"})
		return
	}

	var req updateProfileReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	if err := h.svc.User.UpdateProfile(r.Context(), realm, userID, strings.TrimSpace(req.FirstName), strings.TrimSpace(req.LastName)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "update_failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type resetRequestReq struct {
	Login string `json:"login"`
}

func (h *UserHandler) RequestResetPassword(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	var req resetRequestReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Login) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	u, err := h.repos.User.FindByLogin(r.Context(), realm.ID, strings.TrimSpace(req.Login))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
		return
	}
	token, err := h.svc.User.CreatePasswordReset(r.Context(), realm, u)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "resetToken": token})
}

type resetConfirmReq struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

func (h *UserHandler) ConfirmResetPassword(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	var req resetConfirmReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" || req.NewPassword == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	if err := h.svc.User.ResetPassword(r.Context(), realm, req.Token, req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "reset_failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
