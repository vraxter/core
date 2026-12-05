// Package storage implements durable pure-Go SQLite persistence (WAL mode,
// synchronous=FULL, foreign_keys=ON, busy_timeout=5000), OS-level exclusive
// instance locking, and per-column AES-256-GCM encryption with strict AAD.
// Full databases are never decrypted to temporary files on disk.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

const hkdfSaltMetaKey = "hkdf_salt"

// DB wraps a single-instance pure-Go SQLite database in WAL mode with
// serialized write transactions to prevent SQLITE_BUSY under concurrency.
type DB struct {
	sqlDB   *sql.DB
	lock    *fileLock
	writeMu sync.Mutex
	path    string
}

// Open acquires an exclusive OS-level instance lock, opens SQLite in WAL mode
// with synchronous=FULL, foreign_keys=ON, and busy_timeout=5000, verifies that
// all durability PRAGMAs are active, and runs idempotent schema migrations.
func Open(ctx context.Context, dbPath string) (*DB, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "storage.Open", "persistent filesystem sqlite path is required")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "storage.Open", "failed to resolve sqlite path")
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "storage.Open", "failed to create storage directory")
	}

	lock, err := acquireFileLock(absPath + ".lock")
	if err != nil {
		return nil, err
	}

	dsn := buildSQLiteDSN(absPath, false)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("storage.Open: sql.Open: %w", err)
	}
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(2)

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("storage.Open: ping: %w", err)
	}

	if err := verifyDurabilityPragmas(ctx, sqlDB); err != nil {
		_ = sqlDB.Close()
		_ = lock.Close()
		return nil, err
	}

	db := &DB{
		sqlDB: sqlDB,
		lock:  lock,
		path:  absPath,
	}
	if err := runMigrations(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenReadOnly opens an existing SQLite database in strict read-only mode
// without acquiring the writer lock (intended for offline audit verification).
func OpenReadOnly(ctx context.Context, dbPath string) (*sql.DB, error) {
	absPath, err := filepath.Abs(strings.TrimSpace(dbPath))
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "storage.OpenReadOnly", "invalid sqlite path")
	}
	sqlDB, err := sql.Open("sqlite", buildSQLiteDSN(absPath, true))
	if err != nil {
		return nil, fmt.Errorf("storage.OpenReadOnly: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("storage.OpenReadOnly: ping: %w", err)
	}
	return sqlDB, nil
}

// LoadOrInitSalt loads the persisted 32-byte HKDF installation salt or creates
// and persists a fresh CSPRNG salt on initial bootstrap.
func (d *DB) LoadOrInitSalt(ctx context.Context) ([]byte, error) {
	var salt []byte
	err := d.WriteTx(ctx, func(tx *sql.Tx) error {
		var existing []byte
		qErr := tx.QueryRowContext(ctx, `SELECT value FROM kernel_meta WHERE key = ?`, hkdfSaltMetaKey).Scan(&existing)
		if qErr == nil {
			if len(existing) != crypto.SaltSize {
				return kernel.WrapError(kernel.ErrCryptoFailure, "LoadOrInitSalt", "persisted HKDF salt has invalid length")
			}
			salt = append([]byte(nil), existing...)
			return nil
		}
		if !errors.Is(qErr, sql.ErrNoRows) {
			return fmt.Errorf("query hkdf salt: %w", qErr)
		}
		fresh, genErr := crypto.GenerateRandomBytes(crypto.SaltSize)
		if genErr != nil {
			return genErr
		}
		if _, insErr := tx.ExecContext(ctx, `INSERT INTO kernel_meta (key, value) VALUES (?, ?)`, hkdfSaltMetaKey, fresh); insErr != nil {
			return fmt.Errorf("persist hkdf salt: %w", insErr)
		}
		salt = fresh
		return nil
	})
	if err != nil {
		return nil, err
	}
	return salt, nil
}

// WriteTx executes fn inside a serialized BEGIN IMMEDIATE transaction.
func (d *DB) WriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage.WriteTx: begin: %w", err)
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return errors.Join(err, fmt.Errorf("rollback failed: %w", rbErr))
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage.WriteTx: commit: %w", err)
	}
	return nil
}

// SQL exposes the underlying *sql.DB strictly for read-only queries.
// All writes must go through WriteTx to preserve serialization.
func (d *DB) SQL() *sql.DB {
	return d.sqlDB
}

// Path returns the canonical filesystem path of the SQLite database.
func (d *DB) Path() string {
	return d.path
}

// QuickCheck executes PRAGMA quick_check to detect SQLite B-tree corruption.
func (d *DB) QuickCheck(ctx context.Context) error {
	if d == nil || d.sqlDB == nil {
		return kernel.WrapError(kernel.ErrInvalidConfig, "DB.QuickCheck", "database is closed")
	}
	var res string
	if err := d.sqlDB.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&res); err != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "DB.QuickCheck", err.Error())
	}
	if !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return kernel.WrapError(kernel.ErrAuditTampered, "DB.QuickCheck", "SQLite integrity check failed: "+res)
	}
	return nil
}

// VacuumInto writes a transactionally consistent snapshot of the SQLite database
// to dstPath without stopping active readers or corrupting WAL state.
func (d *DB) VacuumInto(ctx context.Context, dstPath string) error {
	if d == nil || d.sqlDB == nil {
		return kernel.WrapError(kernel.ErrInvalidConfig, "DB.VacuumInto", "database is closed")
	}
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		return err
	}
	escaped := strings.ReplaceAll(absDst, "'", "''")
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err = d.sqlDB.ExecContext(ctx, "VACUUM INTO '"+escaped+"'")
	return err
}

// Close closes SQLite connections first and then releases the exclusive OS lock.
func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	var errs []error
	if d.sqlDB != nil {
		if err := d.sqlDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if d.lock != nil {
		if err := d.lock.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func buildSQLiteDSN(absPath string, readOnly bool) string {
	slashed := filepath.ToSlash(absPath)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slashed)
	if readOnly {
		return "file:" + escaped + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)"
	}
	return "file:" + escaped +
		"?_txlock=immediate" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(FULL)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=temp_store(MEMORY)"
}

func verifyDurabilityPragmas(ctx context.Context, db *sql.DB) error {
	var journalMode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		return fmt.Errorf("verify journal_mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return kernel.WrapError(kernel.ErrInvalidConfig, "verifyDurabilityPragmas", "SQLite journal_mode is not WAL: "+journalMode)
	}
	var syncMode int
	if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil {
		return fmt.Errorf("verify synchronous: %w", err)
	}
	if syncMode < 2 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "verifyDurabilityPragmas", "SQLite synchronous is not FULL")
	}
	var fk int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		return fmt.Errorf("verify foreign_keys: %w", err)
	}
	if fk != 1 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "verifyDurabilityPragmas", "SQLite foreign_keys is not ON")
	}
	return nil
}
