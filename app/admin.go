package app

import (
	"context"
	"database/sql"
	"net/http"
)

func (a *App) listUsers(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, func(u *user) []any { return []any{&u.ID, &u.Email, &u.Name, &u.Role, &u.Disabled} },
		"SELECT id, email, name, role, disabled FROM users ORDER BY id")
	if err != nil {
		return err
	}
	return a.page(w, r, "users", list)
}

func (a *App) setRole(w http.ResponseWriter, r *http.Request) error {
	role := field(r, "role")
	if role != "user" && role != "admin" {
		return wrongInput("There is no such role.")
	}
	return a.changeUser(w, r, "role "+role, func(tx *sql.Tx, id string) error {
		return oneRow(tx.ExecContext(r.Context(), "UPDATE users SET role = ? WHERE id = ?", role, id))
	})
}

// disableUser ends every login too, so none of them works again if the account is enabled later.
func (a *App) disableUser(w http.ResponseWriter, r *http.Request) error {
	disabled, action := true, "account disabled"
	if field(r, "disabled") == "no" {
		disabled, action = false, "account enabled"
	}
	return a.changeUser(w, r, action, func(tx *sql.Tx, id string) error {
		if err := oneRow(tx.ExecContext(r.Context(), "UPDATE users SET disabled = ? WHERE id = ?", disabled, id)); err != nil {
			return err
		}
		return endLogins(r.Context(), tx, id)
	})
}

// changeUser refuses the own account, and whoever is no longer an administrator. So there is always one left.
func (a *App) changeUser(w http.ResponseWriter, r *http.Request, action string, change func(tx *sql.Tx, id string) error) error {
	id := r.PathValue("id")
	if id == userID(r) {
		return wrongInput("You cannot change your own account here.")
	}
	err := a.asAllowed(r, id, func(tx *sql.Tx) error {
		if err := change(tx, id); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: action, about: "user " + id})
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/admin/users")
}

// MakeAdmin gives the account with this address the role admin, for the command "admin". If nobody has a
// password for it yet, it returns a link to choose one.
func (a *App) MakeAdmin(ctx context.Context, address string) (link string, err error) {
	email, err := cleanEmail(address)
	if err != nil {
		return "", err
	}
	err = a.inTransaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users (email, name, role, password, created_at)
			VALUES (?, '', 'admin', '', UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE role = 'admin'`, email)
		if err != nil {
			return err
		}
		return record(ctx, tx, "", event{action: "role admin by command", about: email})
	})
	if err != nil {
		return "", err
	}
	var password string
	if err := a.db.QueryRowContext(ctx, "SELECT password FROM users WHERE email = ?", email).Scan(&password); err != nil || password != "" {
		return "", err
	}
	return a.newLink(ctx, email)
}
