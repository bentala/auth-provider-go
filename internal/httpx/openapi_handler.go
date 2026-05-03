package httpx

import (
	"net/http"
	"strings"

	"github.com/bentala/auth-provider-go/internal/config"
)

type OpenAPIHandler struct {
	cfg *config.Config
}

func NewOpenAPIHandler(deps Deps) *OpenAPIHandler {
	return &OpenAPIHandler{cfg: deps.Cfg}
}

func (h *OpenAPIHandler) ServeJSON(w http.ResponseWriter, _ *http.Request) {
	base := strings.TrimRight(h.cfg.PublicURL, "/")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"openapi": "3.0.3",
		"info": map[string]interface{}{
			"title":   "Auth Provider IAM",
			"version": "0.1.0",
		},
		"servers": []map[string]interface{}{
			{"url": base},
		},
		"paths": map[string]interface{}{
			"/admin/realms": map[string]interface{}{
				"post": map[string]interface{}{
					"summary": "Create realm",
					"responses": map[string]interface{}{
						"201": map[string]interface{}{"description": "Created"},
					},
				},
			},
			"/admin/realms/{realmKey}/clients": map[string]interface{}{
				"post": map[string]interface{}{
					"summary": "Create client",
					"parameters": []map[string]interface{}{
						{"name": "realmKey", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"201": map[string]interface{}{"description": "Created"},
					},
				},
			},
			"/realms/{realmKey}/.well-known/openid-configuration": map[string]interface{}{
				"get": map[string]interface{}{
					"summary": "OIDC discovery",
					"parameters": []map[string]interface{}{
						{"name": "realmKey", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "OK"},
					},
				},
			},
			"/realms/{realmKey}/protocol/openid-connect/token": map[string]interface{}{
				"post": map[string]interface{}{
					"summary": "OIDC token endpoint",
					"parameters": []map[string]interface{}{
						{"name": "realmKey", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "OK"},
					},
				},
			},
			"/realms/{realmKey}/users/register": map[string]interface{}{
				"post": map[string]interface{}{
					"summary": "Register user",
					"parameters": []map[string]interface{}{
						{"name": "realmKey", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"201": map[string]interface{}{"description": "Created"},
					},
				},
			},
			"/realms/{realmKey}/users/login": map[string]interface{}{
				"post": map[string]interface{}{
					"summary": "Login user (issues tokens)",
					"parameters": []map[string]interface{}{
						{"name": "realmKey", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "OK"},
					},
				},
			},
		},
	})
}

func (h *OpenAPIHandler) ServeDocs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>API Docs</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>
      window.ui = SwaggerUIBundle({ url: '/openapi.json', dom_id: '#swagger-ui' });
    </script>
  </body>
</html>`))
}

