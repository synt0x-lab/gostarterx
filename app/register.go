package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

// linkLife is how long a link in an e-mail works.
const linkLife = time.Hour

// cleanEmail returns the address in lower case. It takes only ASCII, because other letters can look like
// the address of somebody else.
func cleanEmail(s string) (string, error) {
	s = strings.ToLower(s)
	parsed, err := mail.ParseAddress(s)
	strange := strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' })
	if err != nil || parsed.Address != s || len(s) > 254 || strange {
		return "", wrongInput("This is not an e-mail address.")
	}
	return s, nil
}

func (a *App) showRegister(w http.ResponseWriter, r *http.Request) error {
	return a.page(w, r, "register", nil)
}

func (a *App) showForgot(w http.ResponseWriter, r *http.Request) error {
	return a.page(w, r, "forgot", nil)
}

func (a *App) register(w http.ResponseWriter, r *http.Request) error { return a.askForMail(w, r, true) }

func (a *App) forgot(w http.ResponseWriter, r *http.Request) error { return a.askForMail(w, r, false) }

// askForMail does not look whether there is an account. sendLink does that later, in the background. So neither
// the answer nor its time can tell it.
func (a *App) askForMail(w http.ResponseWriter, r *http.Request, isNew bool) error {
	email, err := cleanEmail(field(r, "email"))
	if err != nil {
		return err
	}
	if !a.mayMail(r, email) {
		return tooMany
	}
	if !a.queue.add(func(ctx context.Context) error { return a.sendLink(ctx, email, isNew) }) {
		return problem{http.StatusServiceUnavailable, "Too many people ask for an e-mail. Try again in a few minutes."}
	}
	return a.page(w, r, "mailed", email)
}

// sendLink sends the e-mail that fits. isNew says that somebody wants to register.
func (a *App) sendLink(ctx context.Context, email string, isNew bool) error {
	var disabled, ready bool
	err := a.db.QueryRowContext(ctx, "SELECT disabled, password <> '' FROM users WHERE email = ?", email).Scan(&disabled, &ready)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if disabled || (err != nil && !isNew) {
		return nil // no e-mail, and the page does not say so
	}
	if isNew && ready {
		return a.Send(email, "You already have an account", "Somebody wanted to register with this address. You have an account already.\r\n"+
			"If you forgot the password: "+a.PublicURL.JoinPath("forgot").String())
	}
	link, err := a.newLink(ctx, email)
	if err != nil {
		return err
	}
	return a.Send(email, "Choose your password", "Choose your password with this link. It works once, and for one hour:\r\n\r\n"+
		link+"\r\n\r\nIf you did not ask for this, you need not do anything.")
}

// newLink returns a link with which the owner of the address can choose a password. An older link for the
// same address stops working.
func (a *App) newLink(ctx context.Context, email string) (string, error) {
	_, err := a.db.ExecContext(ctx, "DELETE FROM mail_links WHERE email = ?", email)
	if err != nil {
		return "", err
	}
	code := rand.Text()
	res, err := a.db.ExecContext(ctx, `INSERT INTO mail_links (email, code_hash, expires_at)
		VALUES (?, ?, UTC_TIMESTAMP(6) + INTERVAL ? SECOND)`, email, hashOf(code), int(linkLife.Seconds()))
	if err != nil {
		return "", err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return "", err
	}
	return a.PublicURL.JoinPath("password", strconv.FormatInt(id, 10)).String() + "?code=" + code, nil
}

// findLink also says whether the account still needs a name. A link for a disabled account does not work.
const findLink = `SELECT l.email, COALESCE(u.name, '') = '' FROM mail_links l LEFT JOIN users u ON u.email = l.email
	WHERE l.id = ? AND l.code_hash = ? AND l.expires_at > UTC_TIMESTAMP(6) AND NOT COALESCE(u.disabled, FALSE)`

type mailLink struct {
	id        string
	code      []byte
	Email     string
	NeedsName bool
}

func (a *App) linkOf(r *http.Request) (mailLink, error) {
	l := mailLink{id: r.PathValue("id"), code: hashOf(r.URL.Query().Get("code"))}
	err := a.db.QueryRowContext(r.Context(), findLink, l.id, l.code).Scan(&l.Email, &l.NeedsName)
	return l, err
}

// showPassword does not use the link up: some mail programs open every link before the user does.
func (a *App) showPassword(w http.ResponseWriter, r *http.Request) error {
	l, err := a.linkOf(r)
	if err != nil {
		return err
	}
	return a.page(w, r, "password", l)
}

const useLink = "DELETE FROM mail_links WHERE id = ? AND code_hash = ?"

// setPassword uses the link up. It creates the account, or gives an account that exists a new password.
func (a *App) setPassword(w http.ResponseWriter, r *http.Request) error {
	l, err := a.linkOf(r)
	if err != nil {
		return err
	}
	name, password := field(r, "name"), r.PostForm.Get("password")
	if l.NeedsName {
		if err := goodName(name); err != nil {
			return err
		}
	}
	if err := goodPassword(password); err != nil {
		return err
	}
	hash, err := a.hashPassword(r.Context(), password)
	if err != nil {
		return err
	}
	err = a.inTransaction(r.Context(), func(tx *sql.Tx) error {
		// First the user and then the link, as everywhere: otherwise two requests could wait for each other.
		_, err := tx.ExecContext(r.Context(), `INSERT INTO users (email, name, password, created_at)
			VALUES (?, ?, ?, UTC_TIMESTAMP(6)) AS new ON DUPLICATE KEY UPDATE
			password = new.password, name = IF(users.name = '', new.name, users.name)`, l.Email, name, hash)
		if err != nil {
			return err
		}
		// Of two requests at the same time, only one finds the link. The other one keeps nothing.
		if err := oneRow(tx.ExecContext(r.Context(), useLink, l.id, l.code)); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRowContext(r.Context(), "SELECT id FROM users WHERE email = ?", l.Email).Scan(&id); err != nil {
			return err
		}
		if err := endLogins(r.Context(), tx, id); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: id, action: "password set with a link"})
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/login?done=password")
}
