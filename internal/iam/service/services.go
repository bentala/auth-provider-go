package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/bentala/auth-provider-go/internal/config"
	"github.com/bentala/auth-provider-go/internal/iam/model"
	"github.com/bentala/auth-provider-go/internal/iam/repo"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type Services struct {
	Admin *AdminService
	User  *UserService
	OIDC  *OIDCService
}

func New(cfg *config.Config, repos *repo.Repos) (*Services, error) {
	jwtSigner, err := newJWTSigner(cfg.JWTKeyID, cfg.JWTPrivateKeyPEM, cfg.JWTPublicKeyPEM)
	if err != nil {
		return nil, err
	}
	hasher := &PasswordHasher{}
	secure := &SecureTokens{}
	admin := &AdminService{repos: repos, hasher: hasher, secure: secure}
	user := &UserService{cfg: cfg, repos: repos, hasher: hasher, secure: secure}
	oidc := &OIDCService{cfg: cfg, repos: repos, signer: jwtSigner, secure: secure}
	return &Services{Admin: admin, User: user, OIDC: oidc}, nil
}

type PasswordHasher struct{}

func (h *PasswordHasher) Hash(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (h *PasswordHasher) Verify(hash string, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

type SecureTokens struct{}

func (s *SecureTokens) RandomURLSafe(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (s *SecureTokens) HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *SecureTokens) ConstantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type AdminService struct {
	repos  *repo.Repos
	hasher *PasswordHasher
	secure *SecureTokens
}

func (s *AdminService) CreateRealm(ctx context.Context, key, name string, logoURL, primaryHex string) (*model.Realm, error) {
	realm := &model.Realm{
		Key:     key,
		Name:    name,
		Enabled: true,
		Branding: model.RealmBranding{
			LogoURL:    logoURL,
			PrimaryHex: primaryHex,
		},
	}
	if err := s.repos.Realm.Create(ctx, realm); err != nil {
		return nil, err
	}
	return realm, nil
}

func (s *AdminService) CreateClient(ctx context.Context, realm *model.Realm, clientID, name string, redirectURIs []string, scopes []string) (client *model.Client, clientSecret string, err error) {
	secret, err := s.secure.RandomURLSafe(48)
	if err != nil {
		return nil, "", err
	}
	secretHash, err := s.hasher.Hash(secret)
	if err != nil {
		return nil, "", err
	}
	client = &model.Client{
		RealmID:      realm.ID,
		ClientID:     clientID,
		Name:         name,
		SecretHash:   secretHash,
		RedirectURIs: strings.Join(redirectURIs, "\n"),
		ScopesCSV:    strings.Join(scopes, " "),
		Enabled:      true,
	}
	if err := s.repos.Client.Create(ctx, client); err != nil {
		return nil, "", err
	}
	return client, secret, nil
}

func (s *AdminService) CreateRole(ctx context.Context, realm *model.Realm, clientID *uuid.UUID, key, name string) (*model.Role, error) {
	role := &model.Role{
		RealmID:  realm.ID,
		ClientID: clientID,
		Key:      key,
		Name:     name,
	}
	if err := s.repos.Role.Create(ctx, role); err != nil {
		return nil, err
	}
	return role, nil
}

func (s *AdminService) AssignRole(ctx context.Context, realm *model.Realm, userID, roleID uuid.UUID, clientID *uuid.UUID) error {
	ur := &model.UserRole{
		RealmID:  realm.ID,
		UserID:   userID,
		RoleID:   roleID,
		ClientID: clientID,
	}
	return s.repos.UserRole.Assign(ctx, ur)
}

type UserService struct {
	cfg    *config.Config
	repos  *repo.Repos
	hasher *PasswordHasher
	secure *SecureTokens
}

func (s *UserService) Register(ctx context.Context, realm *model.Realm, email, username, password string) (*model.User, error) {
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return nil, err
	}
	u := &model.User{
		RealmID:      realm.ID,
		Email:        strings.ToLower(strings.TrimSpace(email)),
		Username:     strings.TrimSpace(username),
		PasswordHash: hash,
		Enabled:      true,
	}
	if err := s.repos.User.Create(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *UserService) Login(ctx context.Context, realm *model.Realm, login, password string) (*model.User, error) {
	u, err := s.repos.User.FindByLogin(ctx, realm.ID, strings.TrimSpace(login))
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	if !u.Enabled {
		return nil, ErrUserDisabled
	}
	if !s.hasher.Verify(u.PasswordHash, password) {
		return nil, ErrInvalidCredentials
	}
	return u, nil
}

func (s *UserService) UpdateProfile(ctx context.Context, realm *model.Realm, userID uuid.UUID, firstName, lastName string) error {
	return s.repos.User.UpdateProfile(ctx, realm.ID, userID, firstName, lastName)
}

func (s *UserService) CreatePasswordReset(ctx context.Context, realm *model.Realm, user *model.User) (token string, err error) {
	raw, err := s.secure.RandomURLSafe(48)
	if err != nil {
		return "", err
	}
	tokenHash := s.secure.HashToken(raw)
	t := &model.PasswordResetToken{
		RealmID:   realm.ID,
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}
	if err := s.repos.PasswordReset.Create(ctx, t); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *UserService) ResetPassword(ctx context.Context, realm *model.Realm, resetToken, newPassword string) error {
	th := s.secure.HashToken(resetToken)
	t, err := s.repos.PasswordReset.Consume(ctx, th)
	if err != nil {
		return err
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	return s.repos.User.SetPasswordHash(ctx, realm.ID, t.UserID, hash)
}

var ErrInvalidCredentials = errors.New("invalid credentials")
var ErrUserDisabled = errors.New("user disabled")

type OIDCService struct {
	cfg    *config.Config
	repos  *repo.Repos
	signer *jwtSigner
	secure *SecureTokens
}

func (s *OIDCService) Issuer(realmKey string) string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/realms/" + realmKey
}

func (s *OIDCService) JWKS() map[string]interface{} {
	return s.signer.jwks
}

func (s *OIDCService) VerifyJWT(token string) (jwt.MapClaims, error) {
	parsed, err := s.signer.Verify(token)
	if err != nil {
		return nil, err
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}
	validator := jwt.NewValidator(jwt.WithLeeway(30 * time.Second))
	if err := validator.Validate(claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func (s *OIDCService) CreateAuthCode(ctx context.Context, realm *model.Realm, client *model.Client, user *model.User, redirectURI string, scopes []string, nonce string, codeChallenge string, codeChallengeMethod string, ttl time.Duration) (code string, err error) {
	raw, err := s.secure.RandomURLSafe(32)
	if err != nil {
		return "", err
	}
	ch := s.secure.HashToken(raw)
	ac := &model.AuthCode{
		RealmID:             realm.ID,
		ClientID:            client.ID,
		UserID:              user.ID,
		CodeHash:            ch,
		RedirectURI:         redirectURI,
		ScopesCSV:           strings.Join(scopes, " "),
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		ExpiresAt:           time.Now().UTC().Add(ttl),
	}
	if err := s.repos.AuthCode.Create(ctx, ac); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *OIDCService) ExchangeAuthCode(ctx context.Context, realmKey string, realm *model.Realm, client *model.Client, code string, redirectURI string, codeVerifier string) (tokens *TokenSet, err error) {
	codeHash := s.secure.HashToken(code)
	ac, err := s.repos.AuthCode.Consume(ctx, codeHash)
	if err != nil {
		return nil, ErrInvalidGrant
	}
	if ac.RedirectURI != redirectURI {
		return nil, ErrInvalidGrant
	}
	if ac.ClientID != client.ID {
		return nil, ErrInvalidGrant
	}
	if !verifyPKCE(ac.CodeChallengeMethod, ac.CodeChallenge, codeVerifier) {
		return nil, ErrInvalidGrant
	}
	user, err := s.repos.User.GetByID(ctx, realm.ID, ac.UserID)
	if err != nil {
		return nil, ErrInvalidGrant
	}
	return s.IssueTokens(ctx, realmKey, realm, client, user, strings.Fields(ac.ScopesCSV), ac.Nonce)
}

func (s *OIDCService) Refresh(ctx context.Context, realmKey string, realm *model.Realm, client *model.Client, refreshToken string) (*TokenSet, error) {
	th := s.secure.HashToken(refreshToken)
	rt, err := s.repos.RefreshToken.GetActiveByHash(ctx, th)
	if err != nil {
		return nil, ErrInvalidGrant
	}
	if rt.RealmID != realm.ID || rt.ClientID != client.ID {
		return nil, ErrInvalidGrant
	}
	if err := s.repos.RefreshToken.RevokeByHash(ctx, th); err != nil {
		return nil, ErrInvalidGrant
	}
	user, err := s.repos.User.GetByID(ctx, realm.ID, rt.UserID)
	if err != nil {
		return nil, ErrInvalidGrant
	}
	return s.IssueTokens(ctx, realmKey, realm, client, user, strings.Fields(rt.ScopesCSV), "")
}

type TokenSet struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
}

func (s *OIDCService) IssueTokens(ctx context.Context, realmKey string, realm *model.Realm, client *model.Client, user *model.User, scopes []string, nonce string) (*TokenSet, error) {
	now := time.Now().UTC()

	roles, err := s.repos.UserRole.ListForUser(ctx, realm.ID, user.ID)
	if err != nil {
		return nil, err
	}

	var globalRoleIDs []string
	var clientRoleIDs []string
	for _, r := range roles {
		if r.ClientID == nil {
			globalRoleIDs = append(globalRoleIDs, r.RoleID.String())
		} else if *r.ClientID == client.ID {
			clientRoleIDs = append(clientRoleIDs, r.RoleID.String())
		}
	}

	iss := s.Issuer(realmKey)
	accessExp := now.Add(s.cfg.AccessTokenTTL)
	idExp := now.Add(s.cfg.IDTokenTTL)

	accessClaims := jwt.MapClaims{
		"iss":   iss,
		"aud":   client.ClientID,
		"sub":   user.ID.String(),
		"typ":   "at+jwt",
		"iat":   now.Unix(),
		"exp":   accessExp.Unix(),
		"azp":   client.ClientID,
		"scope": strings.Join(scopes, " "),
		"realm": realm.Key,
		"roles": map[string]interface{}{
			"realm":  globalRoleIDs,
			"client": clientRoleIDs,
		},
	}
	accessToken, err := s.signer.Sign(accessClaims)
	if err != nil {
		return nil, err
	}

	idClaims := jwt.MapClaims{
		"iss":                iss,
		"aud":                client.ClientID,
		"sub":                user.ID.String(),
		"typ":                "JWT",
		"iat":                now.Unix(),
		"exp":                idExp.Unix(),
		"azp":                client.ClientID,
		"email":              user.Email,
		"preferred_username": user.Username,
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	idToken, err := s.signer.Sign(idClaims)
	if err != nil {
		return nil, err
	}

	refreshRaw, err := s.secure.RandomURLSafe(48)
	if err != nil {
		return nil, err
	}
	refreshHash := s.secure.HashToken(refreshRaw)
	rt := &model.RefreshToken{
		RealmID:   realm.ID,
		ClientID:  client.ID,
		UserID:    user.ID,
		TokenHash: refreshHash,
		ScopesCSV: strings.Join(scopes, " "),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
	}
	if err := s.repos.RefreshToken.Create(ctx, rt); err != nil {
		return nil, err
	}

	return &TokenSet{
		AccessToken:  accessToken,
		IDToken:      idToken,
		RefreshToken: refreshRaw,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.cfg.AccessTokenTTL / time.Second),
		Scope:        strings.Join(scopes, " "),
	}, nil
}

var ErrInvalidGrant = errors.New("invalid grant")

func verifyPKCE(method, challenge, verifier string) bool {
	if verifier == "" {
		return false
	}
	switch method {
	case "S256":
		sum := sha256.Sum256([]byte(verifier))
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
	case "plain":
		return subtle.ConstantTimeCompare([]byte(verifier), []byte(challenge)) == 1
	default:
		return false
	}
}

type jwtSigner struct {
	kid        string
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	jwks       map[string]interface{}
}

func newJWTSigner(kid, privPEM, pubPEM string) (*jwtSigner, error) {
	privBlock, _ := pem.Decode([]byte(privPEM))
	if privBlock == nil {
		return nil, errors.New("invalid jwt private key pem")
	}
	privKey, err := x509.ParsePKCS1PrivateKey(privBlock.Bytes)
	if err != nil {
		return nil, err
	}

	pubBlock, _ := pem.Decode([]byte(pubPEM))
	if pubBlock == nil {
		return nil, errors.New("invalid jwt public key pem")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		return nil, err
	}
	pubKey, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("jwt public key is not rsa")
	}

	n := base64.RawURLEncoding.EncodeToString(pubKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(intToBytes(pubKey.E))
	jwk := map[string]interface{}{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   n,
		"e":   e,
	}

	return &jwtSigner{
		kid:        kid,
		privateKey: privKey,
		publicKey:  pubKey,
		jwks: map[string]interface{}{
			"keys": []interface{}{jwk},
		},
	}, nil
}

func intToBytes(i int) []byte {
	if i == 0 {
		return []byte{0}
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte(i & 0xff)}, b...)
		i >>= 8
	}
	return b
}

func (s *jwtSigner) Sign(claims jwt.Claims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	t.Header["kid"] = s.kid
	return t.SignedString(s.privateKey)
}

func (s *jwtSigner) Verify(token string) (*jwt.Token, error) {
	return jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return s.publicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
}
