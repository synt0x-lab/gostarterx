package app

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"
)

func goodName(name string) error {
	if n := utf8.RuneCountInString(name); n < 1 || n > 100 {
		return wrongInput("The name needs 1 to 100 characters.")
	}
	return nil
}

func (a *App) showAccount(w http.ResponseWriter, r *http.Request) error {
	return a.page(w, r, "account", nil)
}

// editAccount reads only the name. Whatever else a request has, such as a role, is ignored.
func (a *App) editAccount(w http.ResponseWriter, r *http.Request) error {
	name := field(r, "name")
	if err := goodName(name); err != nil {
		return err
	}
	if err := oneRow(a.db.ExecContext(r.Context(), "UPDATE users SET name = ? WHERE id = ?", name, userID(r))); err != nil {
		return err
	}
	return seeOther(w, r, "/account?done=name")
}

// changePassword ends every session and API token of the user, and starts a new session for this browser.
func (a *App) changePassword(w http.ResponseWriter, r *http.Request) error {
	me := userID(r)
	if !a.tries.allow("password of "+me, a.limits.perPair) {
		return tooMany
	}
	var stored string
	if err := a.db.QueryRowContext(r.Context(), "SELECT password FROM users WHERE id = ?", me).Scan(&stored); err != nil {
		return err
	}
	ok, err := a.checkPassword(r.Context(), r.PostForm.Get("current"), stored)
	if err != nil {
		return err
	}
	if !ok {
		return wrongInput("The current password is wrong.")
	}
	next := r.PostForm.Get("new")
	if err := goodPassword(next); err != nil {
		return err
	}
	hash, err := a.hashPassword(r.Context(), next)
	if err != nil {
		return err
	}
	var cookie *http.Cookie
	err = a.inTransaction(r.Context(), func(tx *sql.Tx) error {
		// Only if it is still the password that was checked: somebody may have changed it in the meantime.
		if err := oneRow(tx.ExecContext(r.Context(), "UPDATE users SET password = ? WHERE id = ? AND password = ?", hash, me, stored)); err != nil {
			return err
		}
		if err := endLogins(r.Context(), tx, me); err != nil {
			return err
		}
		if err := a.audit(r, tx, event{user: me, action: "password changed"}); err != nil {
			return err
		}
		cookie, err = startSession(r.Context(), tx, me, hash)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return wrongInput("The current password is wrong.")
	}
	if err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return seeOther(w, r, "/account?done=password")
}

const tokenLife = 90 * 24 * time.Hour

type token struct {
	ID, Name, Expires string
	MayWrite          bool
}

const (
	tokensOf = `SELECT id, name, DATE(expires_at), may_write FROM tokens
		WHERE owner_id = ? AND expires_at > UTC_TIMESTAMP(6) ORDER BY id`
	removeToken = "DELETE FROM tokens WHERE id = ? AND owner_id = ?"
)

func (a *App) listTokens(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, func(t *token) []any { return []any{&t.ID, &t.Name, &t.Expires, &t.MayWrite} }, tokensOf, userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "tokens", list)
}

// addToken shows the token once. The database has only its hash.
func (a *App) addToken(w http.ResponseWriter, r *http.Request) error {
	name, secret := field(r, "name"), "gsx_"+rand.Text()
	if err := goodName(name); err != nil {
		return err
	}
	err := a.asAllowed(r, "", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), `INSERT INTO tokens (owner_id, name, may_write, token_hash, expires_at)
			VALUES (?, ?, ?, ?, UTC_TIMESTAMP(6) + INTERVAL ? SECOND)`,
			userID(r), name, field(r, "may") == "write", hashOf(secret), int(tokenLife.Seconds()))
		if err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: "token created", about: name})
	})
	if err != nil {
		return err
	}
	return a.page(w, r, "token", secret)
}

func (a *App) deleteToken(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := oneRow(a.db.ExecContext(r.Context(), removeToken, id, userID(r))); err != nil {
		return err
	}
	if err := a.audit(r, a.db, event{user: userID(r), action: "token deleted", about: "token " + id}); err != nil {
		return err
	}
	return seeOther(w, r, "/account/tokens")
}
