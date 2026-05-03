package migrate

import (
	"github.com/bentala/auth-provider-go/internal/iam/model"
	"gorm.io/gorm"
)

func AutoMigrate(db *gorm.DB) error {
	return db.AutoMigrate(
		&model.Realm{},
		&model.RealmBranding{},
		&model.Client{},
		&model.User{},
		&model.Role{},
		&model.UserRole{},
		&model.AuthCode{},
		&model.RefreshToken{},
		&model.PasswordResetToken{},
	)
}

