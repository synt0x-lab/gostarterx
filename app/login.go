package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/gohardenx/guard"
)

const (
	cookieName  = "__Host-session"
	sessionLife = 12 * time.Hour
)

type user struct {
	ID, Email, Name, Role string
	Disabled              bool
}

// hashOf is for secrets that rand.Text made. The database has only the hash, so a copy of it opens nothing.
// It is too fast for passwords, see hashPassword.
func hashOf(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

const findSession = `SELECT u.id, u.role FROM sessions s JOIN users u ON u.id = s.user_id
	WHERE s.token_hash = ? AND s.expires_at > UTC_TIMESTAMP(6) AND NOT u.disabled`

const findToken = `SELECT u.id, IF(t.may_write, 'write token', 'read token') FROM tokens t JOIN users u ON u.id = t.owner_id
	WHERE t.token_hash = ? AND t.expires_at > UTC_TIMESTAMP(6) AND NOT u.disabled`

// apiToken returns the token of a program. A proxy can ask for a password of its own, with "Basic" in the same
// header, and that says nothing about our users.
func apiToken(r *http.Request) (token string, is bool) {
	return strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// whoSent tells guard who sent a request. It asks the database each time. So a logout, a disabled
// account and a role that was taken away count at once.
func (a *App) whoSent(r *http.Request) (guard.User, error) { return whoSentNow(r, a.db) }

func whoSentNow(r *http.Request, db database) (guard.User, error) {
	query, secret := findSession, ""
	if token, is := apiToken(r); is {
		query, secret = findToken, token
	} else if c, err := r.Cookie(cookieName); err == nil {
		secret = c.Value
	} else {
		return guard.User{}, nil // a visitor
	}
	var id, role string
	err := db.QueryRowContext(r.Context(), query, hashOf(secret)).Scan(&id, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return guard.User{}, nil
	}
	if err != nil {
		return guard.User{}, err
	}
	return guard.User{ID: id, Roles: []string{role}}, nil
}

// asAllowed does work in a transaction, but only if the user may still do it. guard has asked before, but until
// now the login can have ended, or the role can be another one. Use it for whatever gives access that lasts, such
// as an API token. It locks the user, and also the other one if work changes somebody, so that nothing about
// them changes before the end. It locks in the order of the numbers: otherwise two administrators who change each
// other would wait for ever.
func (a *App) asAllowed(r *http.Request, other string, work func(tx *sql.Tx) error) error {
	return a.inTransaction(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), "SELECT id FROM users WHERE id IN (?, ?) ORDER BY id FOR UPDATE", userID(r), other)
		if err != nil {
			return err
		}
		now, err := whoSentNow(r, tx)
		if err != nil {
			return err
		}
		if now.ID != userID(r) || !slices.Equal(now.Roles, guard.UserOf(r).Roles) {
			return problem{http.StatusForbidden, "You may no longer do this. Sign in again."}
		}
		return work(tx)
	})
}

// me returns the user for the menu of a page. It is empty for a visitor.
func (a *App) me(r *http.Request) (user, error) {
	who := guard.UserOf(r)
	if who.ID == "" { // on a public page, guard does not ask
		var err error
		if who, err = a.whoSent(r); err != nil || who.ID == "" {
			return user{}, err
		}
	}
	u := user{ID: who.ID}
	err := a.db.QueryRowContext(r.Context(), "SELECT email, name, role FROM users WHERE id = ?", u.ID).
		Scan(&u.Email, &u.Name, &u.Role)
	return u, err
}

// addSession locks the user (FOR SHARE), so nobody can change the password between the comparison and the
// new session.
const addSession = `INSERT INTO sessions (token_hash, user_id, expires_at)
	SELECT ?, id, UTC_TIMESTAMP(6) + INTERVAL ? SECOND FROM users
	WHERE id = ? AND password = ? AND NOT disabled FOR SHARE`

// startSession signs a user in. stored is the hash of the password that was checked. If the account has
// another one by now, or is disabled, the error is sql.ErrNoRows.
func startSession(ctx context.Context, db database, userID, stored string) (*http.Cookie, error) {
	token := rand.Text()
	err := oneRow(db.ExecContext(ctx, addSession, hashOf(token), int(sessionLife.Seconds()), userID, stored))
	return guard.Cookie(cookieName, token, sessionLife), err
}

const endSession = "DELETE FROM sessions WHERE token_hash = ?"

// endLogins removes everything with which somebody could still use the account: the sessions, the API tokens
// and the links in e-mails.
func endLogins(ctx context.Context, tx *sql.Tx, userID string) error {
	for _, query := range []string{
		"DELETE FROM sessions WHERE user_id = ?",
		"DELETE FROM tokens WHERE owner_id = ?",
		"DELETE FROM mail_links WHERE email = (SELECT email FROM users WHERE id = ?)",
	} {
		if _, err := tx.ExecContext(ctx, query, userID); err != nil {
			return err
		}
	}
	return nil
}

// localPath returns next if it is a page of this application. Otherwise a link to the login could lead
// to the website of somebody else.
func localPath(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(next, "/") ||
		strings.HasPrefix(next, "//") || strings.Contains(next, `\`) {
		return "/notes"
	}
	return next
}

func (a *App) showLogin(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	return a.page(w, r, "login", struct {
		Next  string
		Ready bool // a password was just chosen
	}{localPath(q.Get("next")), q.Has("ready")})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) error {
	email, _ := cleanEmail(field(r, "email")) // empty if it is none, and nobody has that
	if !a.mayTry(r, email) {
		return tooMany
	}
	var id, stored string
	err := a.db.QueryRowContext(r.Context(), "SELECT id, password FROM users WHERE email = ? AND NOT disabled", email).
		Scan(&id, &stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ok, err := a.checkPassword(r.Context(), r.PostForm.Get("password"), stored)
	if err != nil {
		return err
	}
	var cookie *http.Cookie
	if ok {
		cookie, err = startSession(r.Context(), a.db, id, stored)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if !ok || err != nil {
		if err := a.audit(r, a.db, event{user: id, action: "login refused"}); err != nil {
			return err
		}
		// The same for a wrong password, an unknown address and a disabled account.
		return problem{http.StatusUnauthorized, "The e-mail address or the password is wrong."}
	}
	a.removeOld(r.Context())
	if err := a.audit(r, a.db, event{user: id, action: "login"}); err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return seeOther(w, r, localPath(r.PostForm.Get("next")))
}

// removeOld removes what is over, of everybody. It looks before it deletes, because a DELETE locks rows that
// other requests need, also if it finds nothing. If it fails, the next login does it.
func (a *App) removeOld(ctx context.Context) {
	for _, table := range []string{"sessions", "tokens", "mail_links"} {
		const old = " WHERE expires_at <= UTC_TIMESTAMP(6)"
		var some bool
		err := a.db.QueryRowContext(ctx, "SELECT COUNT(*) > 0 FROM "+table+old).Scan(&some)
		if some {
			_, err = a.db.ExecContext(ctx, "DELETE FROM "+table+old)
		}
		if err != nil {
			slog.Warn("old rows were not removed", "table", table, "error", err)
		}
	}
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(cookieName); err == nil {
		if _, err := a.db.ExecContext(r.Context(), endSession, hashOf(c.Value)); err != nil {
			return err
		}
	}
	http.SetCookie(w, guard.Cookie(cookieName, "", -1))
	return seeOther(w, r, "/login")
}
