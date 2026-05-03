package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestApplySQLMigrations(t *testing.T) {
	dsn := os.Getenv("POSTGRES_DSN_TEST")
	if strings.TrimSpace(dsn) == "" {
		t.Skip("POSTGRES_DSN_TEST not set")
	}

	gdb, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)

	schema := "test_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	if err := gdb.Exec(`CREATE SCHEMA ` + schema).Error; err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec(`DROP SCHEMA ` + schema + ` CASCADE`).Error
	})
	if err := gdb.Exec(`SET search_path TO ` + schema).Error; err != nil {
		t.Fatalf("set search_path: %v", err)
	}

	dir, err := migrationsDirFromPackageWD()
	if err != nil {
		t.Fatalf("migrations dir: %v", err)
	}

	if err := ApplySQLMigrations(gdb, dir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	if err := ApplySQLMigrations(gdb, dir); err != nil {
		t.Fatalf("apply migrations (idempotent): %v", err)
	}

	for _, table := range []string{
		"schema_migrations",
		"realms",
		"realm_brandings",
		"clients",
		"users",
		"roles",
		"user_roles",
		"auth_codes",
		"refresh_tokens",
		"password_reset_tokens",
	} {
		var name *string
		if err := gdb.Raw(`SELECT to_regclass(?)`, table).Scan(&name).Error; err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if name == nil || *name == "" {
			t.Fatalf("table %s not found", table)
		}
	}

	var count int64
	if err := gdb.Raw(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count).Error; err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 applied migration, got %d", count)
	}
}

func migrationsDirFromPackageWD() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	return filepath.Join(root, "migrations"), nil
}

