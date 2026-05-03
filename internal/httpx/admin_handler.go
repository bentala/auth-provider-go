package httpx

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/bentala/auth-provider-go/internal/iam/service"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type AdminHandler struct {
	svc   *service.Services
	repos *repo.Repos
}

func NewAdminHandler(deps Deps) *AdminHandler {
	return &AdminHandler{svc: deps.Services, repos: deps.Repos}
}

type createRealmReq struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	LogoURL    string `json:"logoUrl"`
	PrimaryHex string `json:"primaryHex"`
}

func (h *AdminHandler) CreateRealm(w http.ResponseWriter, r *http.Request) {
	var req createRealmReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	req.Name = strings.TrimSpace(req.Name)
	if req.Key == "" || req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	if req.PrimaryHex == "" {
		req.PrimaryHex = "#2563eb"
	}

	realm, err := h.svc.Admin.CreateRealm(r.Context(), req.Key, req.Name, req.LogoURL, req.PrimaryHex)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "create_failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":   realm.ID.String(),
		"key":  realm.Key,
		"name": realm.Name,
	})
}

type createClientReq struct {
	ClientID     string   `json:"clientId"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirectUris"`
	Scopes       []string `json:"scopes"`
}

func (h *AdminHandler) CreateClient(w http.ResponseWriter, r *http.Request) {
	realmKey := chi.URLParam(r, "realmKey")
	realm := realmFromCtx(r.Context())
	if realm == nil || realm.Key != realmKey {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}

	var req createClientReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.Name = strings.TrimSpace(req.Name)
	if req.ClientID == "" || req.Name == "" || len(req.RedirectURIs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}

	client, secret, err := h.svc.Admin.CreateClient(r.Context(), realm, req.ClientID, req.Name, req.RedirectURIs, req.Scopes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "create_failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":           client.ID.String(),
		"clientId":     client.ClientID,
		"name":         client.Name,
		"clientSecret": secret,
	})
}

type createRoleReq struct {
	ClientUUID *string `json:"clientUuid"`
	Key        string  `json:"key"`
	Name       string  `json:"name"`
}

func (h *AdminHandler) CreateRole(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}

	var req createRoleReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	req.Name = strings.TrimSpace(req.Name)
	if req.Key == "" || req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}

	var clientID *uuid.UUID
	if req.ClientUUID != nil && strings.TrimSpace(*req.ClientUUID) != "" {
		parsed, err := uuid.Parse(*req.ClientUUID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_client_uuid"})
			return
		}
		clientID = &parsed
	}

	role, err := h.svc.Admin.CreateRole(r.Context(), realm, clientID, req.Key, req.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "create_failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":   role.ID.String(),
		"key":  role.Key,
		"name": role.Name,
	})
}

func (h *AdminHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}

	users, err := h.repos.User.List(r.Context(), realm.ID, 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"error": "list_failed"})
		return
	}

	out := make([]map[string]interface{}, 0, len(users))
	for _, u := range users {
		out = append(out, map[string]interface{}{
			"id":        u.ID.String(),
			"email":     u.Email,
			"username":  u.Username,
			"firstName": u.FirstName,
			"lastName":  u.LastName,
			"enabled":   u.Enabled,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"users": out})
}

type assignRoleReq struct {
	RoleID   string  `json:"roleId"`
	ClientID *string `json:"clientId"`
}

func (h *AdminHandler) AssignRole(w http.ResponseWriter, r *http.Request) {
	realm := realmFromCtx(r.Context())
	if realm == nil {
		writeJSON(w, http.StatusNotFound, map[string]interface{}{"error": "realm_not_found"})
		return
	}
	userID, err := uuid.Parse(chi.URLParam(r, "userID"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_user_id"})
		return
	}

	var req assignRoleReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		return
	}

	roleID, err := uuid.Parse(strings.TrimSpace(req.RoleID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_role_id"})
		return
	}

	var clientUUID *uuid.UUID
	if req.ClientID != nil && strings.TrimSpace(*req.ClientID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(*req.ClientID))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid_client_id"})
			return
		}
		clientUUID = &parsed
	}

	if err := h.svc.Admin.AssignRole(r.Context(), realm, userID, roleID, clientUUID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"error": "assign_failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
