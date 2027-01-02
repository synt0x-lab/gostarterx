package app

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gohardenx/guard"
)

//go:embed pages static
var files embed.FS

var pages = template.Must(template.ParseFS(files, "pages/*.html"))

// A handler writes a page, or returns an error. Then handle writes the answer.
type handler func(w http.ResponseWriter, r *http.Request) error

// A problem is an error that the user may read.
type problem struct {
	status int
	text   string
}

func (p problem) Error() string { return p.text }

var tooMany = problem{http.StatusTooManyRequests, "Too many attempts. Try again in a quarter of an hour."}

// wrongInput tells the user what to change in a form.
func wrongInput(text string) error { return problem{http.StatusUnprocessableEntity, text} }

// plainNumber is how the database writes the number of a row.
var plainNumber = regexp.MustCompile("^[1-9][0-9]*$")

// handle reads the form before it calls h, so no handler can forget to look whether that failed. It also
// looks at the numbers in the path, because MySQL takes "07" and "7.0" for 7, but a comparison in Go does not.
func (a *App) handle(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := r.ParseForm()
		var tooLarge *http.MaxBytesError
		if err != nil && !errors.As(err, &tooLarge) {
			err = problem{http.StatusBadRequest, "The form could not be read."}
		}
		for _, name := range []string{"id", "note", "notebook"} {
			if v := r.PathValue(name); v != "" && !plainNumber.MatchString(v) {
				err = sql.ErrNoRows
			}
		}
		if err == nil {
			err = h(w, r)
		}
		var p problem
		switch {
		case err == nil:
		case errors.As(err, &p):
			a.writeProblem(w, r, p)
		case errors.As(err, &tooLarge):
			a.refuse(w, r, http.StatusRequestEntityTooLarge)
		case errors.Is(err, sql.ErrNoRows):
			a.refuse(w, r, http.StatusNotFound)
		default:
			// The pattern and not the address, which can have the code of a link.
			a.Log.Error("a request failed", "route", r.Pattern, "error", err)
			a.refuse(w, r, http.StatusInternalServerError)
		}
	})
}

// refuse answers a request that was stopped. A visitor who wants to read a page gets the login form, but a
// program with an API token does not.
func (a *App) refuse(w http.ResponseWriter, r *http.Request, status int) {
	_, isProgram := apiToken(r)
	if status == http.StatusUnauthorized && r.Method == http.MethodGet && !isProgram {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	a.writeProblem(w, r, problem{status, http.StatusText(status)})
}

// view is what a page gets: the user for the menu, its own data, and what was just done.
type view struct {
	Me   user
	Data any
	Done string
}

// done has the texts that a page shows after a redirect, by the field "done" of its address. A link of somebody
// else can only choose one of them, and not bring its own.
var done = map[string]string{
	"name":     "Your name is saved.",
	"password": "Your password is saved.",
	"notebook": "The notebook is there.",
	"import":   "All notes of the file are imported.",
	"logout":   "You are signed out.",

	"left":      "You are no longer in the team.",
	"role":      "The role is saved.",
	"removed":   "The member is removed.",
	"deleted":   "The team is deleted, with all its notes.",
	"invited":   "The invitation is there, and an e-mail is on its way.",
	"joined":    "You are in the team now.",
	"declined":  "You declined the invitation.",
	"withdrawn": "The invitation is withdrawn.",
}

func (a *App) writeProblem(w http.ResponseWriter, r *http.Request, p problem) {
	me, _ := a.me(r) // if the database fails, the page has the menu of a visitor
	if err := render(w, p.status, "problem", view{Me: me, Data: p.text}); err != nil {
		a.Log.Error("the page for a problem failed", "error", err)
	}
}

func (a *App) page(w http.ResponseWriter, r *http.Request, name string, data any) error {
	me, err := a.me(r)
	if err != nil {
		return err
	}
	return render(w, http.StatusOK, name, view{me, data, done[r.URL.Query().Get("done")]})
}

// render completes the page before it sends the first byte, so an error can still get its own answer.
func render(w http.ResponseWriter, status int, name string, v view) error {
	var b bytes.Buffer
	if err := pages.ExecuteTemplate(&b, name, v); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = b.WriteTo(w) // fails only if the browser is gone
	return nil
}

func seeOther(w http.ResponseWriter, r *http.Request, to string) error {
	http.Redirect(w, r, to, http.StatusSeeOther)
	return nil
}

// field returns a field of the form without spaces around it, as text that MySQL can store. Do not use it for
// passwords.
func field(r *http.Request, name string) string {
	return strings.TrimSpace(strings.ToValidUTF8(r.PostForm.Get(name), "\uFFFD"))
}

func userID(r *http.Request) string { return guard.UserOf(r).ID }

// owns returns the function with which guard asks whether an object belongs to the user. query wants the number of the
// object, and then that of the user once or several times.
func (a *App) owns(query string) func(context.Context, guard.User, map[string]string) (bool, error) {
	return func(ctx context.Context, u guard.User, params map[string]string) (bool, error) {
		id, err := strconv.ParseUint(params["id"], 10, 64)
		if err != nil {
			return false, nil // not a number, so there is no such object
		}
		args := []any{id}
		for range strings.Count(query, "?") - 1 {
			args = append(args, u.ID)
		}
		var n int
		err = a.db.QueryRowContext(ctx, query, args...).Scan(&n)
		return n == 1, err
	}
}

// An event is a row of the audit log. It must never hold a password or a code.
type event struct{ user, action, about string }

func (a *App) audit(r *http.Request, db database, e event) error {
	return record(r.Context(), db, a.clientIP(r).String(), e)
}

// record is audit for a command, which has no request.
func record(ctx context.Context, db database, ip string, e event) error {
	_, err := db.ExecContext(ctx, `INSERT INTO audit_log (at, user_id, ip, action, about)
		VALUES (UTC_TIMESTAMP(6), NULLIF(?, ''), ?, ?, ?)`, e.user, ip, e.action, e.about)
	return err
}

func (a *App) home(w http.ResponseWriter, r *http.Request) error { return a.page(w, r, "home", nil) }

// healthy says that the application and its database work, and nothing else: everybody may ask.
func (a *App) healthy(w http.ResponseWriter, r *http.Request) error {
	if err := a.db.PingContext(r.Context()); err != nil {
		return err
	}
	_, _ = w.Write([]byte("ok"))
	return nil
}

func (a *App) style(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "public, max-age=3600") // the same for everybody
	http.ServeFileFS(w, r, files, "static/style.css")
	return nil
}

func (a *App) nothing(http.ResponseWriter, *http.Request) error { return sql.ErrNoRows }
