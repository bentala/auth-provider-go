package repo

import (
	"context"
	"errors"
	"time"

	"github.com/bentala/auth-provider-go/internal/iam/model"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Repos struct {
	Realm         *RealmRepo
	Client        *ClientRepo
	User          *UserRepo
	Role          *RoleRepo
	UserRole      *UserRoleRepo
	AuthCode      *AuthCodeRepo
	RefreshToken  *RefreshTokenRepo
	PasswordReset *PasswordResetRepo
}

func New(db *gorm.DB) *Repos {
	return &Repos{
		Realm:         &RealmRepo{db: db},
		Client:        &ClientRepo{db: db},
		User:          &UserRepo{db: db},
		Role:          &RoleRepo{db: db},
		UserRole:      &UserRoleRepo{db: db},
		AuthCode:      &AuthCodeRepo{db: db},
		RefreshToken:  &RefreshTokenRepo{db: db},
		PasswordReset: &PasswordResetRepo{db: db},
	}
}

type RealmRepo struct{ db *gorm.DB }

func (r *RealmRepo) Create(ctx context.Context, realm *model.Realm) error {
	return r.db.WithContext(ctx).Create(realm).Error
}

func (r *RealmRepo) GetByKey(ctx context.Context, key string) (*model.Realm, error) {
	var realm model.Realm
	err := r.db.WithContext(ctx).Preload("Branding").Where("key = ?", key).First(&realm).Error
	if err != nil {
		return nil, err
	}
	return &realm, nil
}

type ClientRepo struct{ db *gorm.DB }

func (r *ClientRepo) Create(ctx context.Context, client *model.Client) error {
	return r.db.WithContext(ctx).Create(client).Error
}

func (r *ClientRepo) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (*model.Client, error) {
	var c model.Client
	err := r.db.WithContext(ctx).Where("realm_id = ? AND client_id = ?", realmID, clientID).First(&c).Error
	if err != nil {
		return nil, err
	}
	return &c, nil
}

type UserRepo struct{ db *gorm.DB }

func (r *UserRepo) Create(ctx context.Context, u *model.User) error {
	return r.db.WithContext(ctx).Create(u).Error
}

func (r *UserRepo) GetByID(ctx context.Context, realmID uuid.UUID, userID uuid.UUID) (*model.User, error) {
	var u model.User
	err := r.db.WithContext(ctx).Where("realm_id = ? AND id = ?", realmID, userID).First(&u).Error
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *UserRepo) FindByLogin(ctx context.Context, realmID uuid.UUID, login string) (*model.User, error) {
	var u model.User
	err := r.db.WithContext(ctx).
		Where("realm_id = ? AND (email = ? OR username = ?)", realmID, login, login).
		First(&u).Error
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *UserRepo) List(ctx context.Context, realmID uuid.UUID, limit int) ([]model.User, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var users []model.User
	err := r.db.WithContext(ctx).Where("realm_id = ?", realmID).Limit(limit).Order("created_at desc").Find(&users).Error
	return users, err
}

func (r *UserRepo) UpdateProfile(ctx context.Context, realmID uuid.UUID, userID uuid.UUID, firstName, lastName string) error {
	return r.db.WithContext(ctx).
		Model(&model.User{}).
		Where("realm_id = ? AND id = ?", realmID, userID).
		Updates(map[string]interface{}{
			"first_name": firstName,
			"last_name":  lastName,
		}).Error
}

func (r *UserRepo) SetPasswordHash(ctx context.Context, realmID uuid.UUID, userID uuid.UUID, passwordHash string) error {
	return r.db.WithContext(ctx).
		Model(&model.User{}).
		Where("realm_id = ? AND id = ?", realmID, userID).
		Update("password_hash", passwordHash).Error
}

type RoleRepo struct{ db *gorm.DB }

func (r *RoleRepo) Create(ctx context.Context, role *model.Role) error {
	return r.db.WithContext(ctx).Create(role).Error
}

func (r *RoleRepo) GetByID(ctx context.Context, realmID uuid.UUID, roleID uuid.UUID) (*model.Role, error) {
	var role model.Role
	err := r.db.WithContext(ctx).Where("realm_id = ? AND id = ?", realmID, roleID).First(&role).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

type UserRoleRepo struct{ db *gorm.DB }

func (r *UserRoleRepo) Assign(ctx context.Context, ur *model.UserRole) error {
	return r.db.WithContext(ctx).Create(ur).Error
}

func (r *UserRoleRepo) ListForUser(ctx context.Context, realmID uuid.UUID, userID uuid.UUID) ([]model.UserRole, error) {
	var urs []model.UserRole
	err := r.db.WithContext(ctx).Where("realm_id = ? AND user_id = ?", realmID, userID).Find(&urs).Error
	return urs, err
}

type AuthCodeRepo struct{ db *gorm.DB }

func (r *AuthCodeRepo) Create(ctx context.Context, code *model.AuthCode) error {
	return r.db.WithContext(ctx).Create(code).Error
}

func (r *AuthCodeRepo) Consume(ctx context.Context, codeHash string) (*model.AuthCode, error) {
	var out model.AuthCode
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("code_hash = ?", codeHash).First(&out).Error; err != nil {
			return err
		}
		if out.UsedAt != nil {
			return ErrCodeUsed
		}
		if time.Now().UTC().After(out.ExpiresAt) {
			return ErrCodeExpired
		}
		now := time.Now().UTC()
		return tx.Model(&model.AuthCode{}).Where("id = ?", out.ID).Update("used_at", &now).Error
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

var ErrCodeUsed = errors.New("auth code used")
var ErrCodeExpired = errors.New("auth code expired")

type RefreshTokenRepo struct{ db *gorm.DB }

func (r *RefreshTokenRepo) Create(ctx context.Context, t *model.RefreshToken) error {
	return r.db.WithContext(ctx).Create(t).Error
}

func (r *RefreshTokenRepo) GetActiveByHash(ctx context.Context, hash string) (*model.RefreshToken, error) {
	var rt model.RefreshToken
	err := r.db.WithContext(ctx).Where("token_hash = ? AND revoked_at IS NULL", hash).First(&rt).Error
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(rt.ExpiresAt) {
		return nil, gorm.ErrRecordNotFound
	}
	return &rt, nil
}

func (r *RefreshTokenRepo) RevokeByHash(ctx context.Context, hash string) error {
	now := time.Now().UTC()
	return r.db.WithContext(ctx).Model(&model.RefreshToken{}).Where("token_hash = ? AND revoked_at IS NULL", hash).Update("revoked_at", &now).Error
}

type PasswordResetRepo struct{ db *gorm.DB }

func (r *PasswordResetRepo) Create(ctx context.Context, t *model.PasswordResetToken) error {
	return r.db.WithContext(ctx).Create(t).Error
}

func (r *PasswordResetRepo) Consume(ctx context.Context, tokenHash string) (*model.PasswordResetToken, error) {
	var out model.PasswordResetToken
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("token_hash = ?", tokenHash).First(&out).Error; err != nil {
			return err
		}
		if out.UsedAt != nil {
			return ErrResetUsed
		}
		if time.Now().UTC().After(out.ExpiresAt) {
			return ErrResetExpired
		}
		now := time.Now().UTC()
		return tx.Model(&model.PasswordResetToken{}).Where("id = ?", out.ID).Update("used_at", &now).Error
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

var ErrResetUsed = errors.New("reset token used")
var ErrResetExpired = errors.New("reset token expired")
