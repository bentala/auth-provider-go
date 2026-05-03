package model

import (
	"time"

	"github.com/google/uuid"
)

type Realm struct {
	Base
	Key     string `gorm:"uniqueIndex;size:64;not null"`
	Name    string `gorm:"size:128;not null"`
	Enabled bool   `gorm:"not null;default:true"`

	Branding RealmBranding `gorm:"constraint:OnDelete:CASCADE"`
}

type RealmBranding struct {
	Base
	RealmID    uuid.UUID `gorm:"type:uuid;uniqueIndex;not null"`
	LogoURL    string    `gorm:"size:512;not null;default:''"`
	PrimaryHex string    `gorm:"size:16;not null;default:'#2563eb'"`
}

type Client struct {
	Base
	RealmID      uuid.UUID `gorm:"type:uuid;index;not null"`
	ClientID     string    `gorm:"size:128;index;not null"`
	Name         string    `gorm:"size:128;not null"`
	SecretHash   string    `gorm:"size:255;not null"`
	RedirectURIs string    `gorm:"type:text;not null;default:''"`
	ScopesCSV    string    `gorm:"type:text;not null;default:''"`
	Enabled      bool      `gorm:"not null;default:true"`
}

type User struct {
	Base
	RealmID      uuid.UUID `gorm:"type:uuid;index;not null"`
	Email        string    `gorm:"size:320;index;not null"`
	Username     string    `gorm:"size:64;index;not null"`
	PasswordHash string    `gorm:"size:255;not null"`
	FirstName    string    `gorm:"size:128;not null;default:''"`
	LastName     string    `gorm:"size:128;not null;default:''"`
	Enabled      bool      `gorm:"not null;default:true"`
}

type Role struct {
	Base
	RealmID  uuid.UUID  `gorm:"type:uuid;index;not null"`
	ClientID *uuid.UUID `gorm:"type:uuid;index"`
	Key      string     `gorm:"size:128;index;not null"`
	Name     string     `gorm:"size:128;not null"`
}

type UserRole struct {
	Base
	RealmID  uuid.UUID  `gorm:"type:uuid;index;not null"`
	UserID   uuid.UUID  `gorm:"type:uuid;index;not null"`
	RoleID   uuid.UUID  `gorm:"type:uuid;index;not null"`
	ClientID *uuid.UUID `gorm:"type:uuid;index"`
}

type AuthCode struct {
	Base
	RealmID uuid.UUID `gorm:"type:uuid;index;not null"`
	ClientID uuid.UUID `gorm:"type:uuid;index;not null"`
	UserID   uuid.UUID `gorm:"type:uuid;index;not null"`

	CodeHash            string `gorm:"size:255;uniqueIndex;not null"`
	RedirectURI         string `gorm:"type:text;not null"`
	ScopesCSV           string `gorm:"type:text;not null;default:''"`
	Nonce               string `gorm:"size:255;not null;default:''"`
	CodeChallenge       string `gorm:"size:255;not null"`
	CodeChallengeMethod string `gorm:"size:16;not null"`

	ExpiresAt time.Time `gorm:"index;not null"`
	UsedAt    *time.Time `gorm:"index"`
}

type RefreshToken struct {
	Base
	RealmID  uuid.UUID `gorm:"type:uuid;index;not null"`
	ClientID uuid.UUID `gorm:"type:uuid;index;not null"`
	UserID   uuid.UUID `gorm:"type:uuid;index;not null"`

	TokenHash string `gorm:"size:255;uniqueIndex;not null"`
	ScopesCSV string `gorm:"type:text;not null;default:''"`

	ExpiresAt time.Time  `gorm:"index;not null"`
	RevokedAt *time.Time `gorm:"index"`
}

type PasswordResetToken struct {
	Base
	RealmID   uuid.UUID `gorm:"type:uuid;index;not null"`
	UserID    uuid.UUID `gorm:"type:uuid;index;not null"`
	TokenHash string    `gorm:"size:255;uniqueIndex;not null"`
	ExpiresAt  time.Time `gorm:"index;not null"`
	UsedAt     *time.Time `gorm:"index"`
}

