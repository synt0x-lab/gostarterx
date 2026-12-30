package app

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/go-sql-driver/mysql"
)

//go:embed migrations/*.sql
var migrations embed.FS

// database is a *sql.DB or a *sql.Tx.
type database interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Open connects to MySQL.
func Open(ctx context.Context, address string) (*sql.DB, error) { return open(ctx, address, false) }

func open(ctx context.Context, address string, severalStatements bool) (*sql.DB, error) {
	c, err := mysql.ParseDSN(address)
	if err != nil {
		return nil, errors.New("the address of the database is not valid") // err could show the password
	}
	c.MultiStatements = severalStatements // only for migrations: it makes an SQL injection worse
	c.ClientFoundRows = true              // so an UPDATE that changes nothing still counts its row, see oneRow
	// Each statement sees what was saved before it, and locks only the rows that it finds.
	c.Params = map[string]string{"transaction_isolation": "'READ-COMMITTED'"}
	connector, err := mysql.NewConnector(c)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(20)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// Migrate runs each file in the folder migrations once, in the order of the names. address is that of the
// account that may change tables. MySQL cannot take back half of a file: if one fails, repair it by hand.
func Migrate(ctx context.Context, address string) error {
	db, err := open(ctx, address, true)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS migrations (name VARCHAR(200) PRIMARY KEY)"); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	for _, name := range names {
		var done bool
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) > 0 FROM migrations WHERE name = ?", name).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		text, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, string(text)); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO migrations (name) VALUES (?)", name); err != nil {
			return err
		}
	}
	return nil
}

// inTransaction keeps all that work does, or nothing of it.
func (a *App) inTransaction(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := work(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// oneRow returns sql.ErrNoRows, which becomes a 404, if a statement found no row. Without it, a page could
// say that something was saved although nothing was.
func oneRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

// rows returns all rows of a query. columns says where the columns of one row go.
func rows[T any](ctx context.Context, db *sql.DB, columns func(*T) []any, query string, args ...any) ([]T, error) {
	found, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = found.Close() }()
	var list []T
	for found.Next() {
		var x T
		if err := found.Scan(columns(&x)...); err != nil {
			return nil, err
		}
		list = append(list, x)
	}
	return list, found.Err()
}
