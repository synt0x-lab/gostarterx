package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests let two things happen at the same time. They do not depend on speed: a lock in MySQL holds one
// of them until the other one is done.

// during runs the statements in a transaction and starts request before the end of it. When request waits for
// a lock of the transaction, during saves the transaction, and returns the answer.
func (a *testApp) during(statements []string, request func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	a.t.Helper()
	tx, err := a.db.Begin()
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, s := range statements {
		if _, err := tx.Exec(s); err != nil {
			a.t.Fatal(err)
		}
	}
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- request() }()
	var name string
	if err := tx.QueryRow("SELECT DATABASE()").Scan(&name); err != nil {
		a.t.Fatal(err)
	}
	for range 200 {
		waiting, err := waitsForLock(name)
		if err != nil {
			a.t.Fatal(err)
		}
		if waiting {
			if err := tx.Commit(); err != nil {
				a.t.Fatal(err)
			}
			return <-answer
		}
		select {
		case w := <-answer:
			a.t.Error("the request did not wait for the lock, so the test shows nothing")
			return w
		default:
		}
	}
	a.t.Fatal("the request neither ends nor waits for a lock")
	return nil
}

var listing sync.Mutex

// waitsForLock says whether a statement in this database waits. MySQL makes the list anew only if nobody has
// read it for 100 ms. So the tests, which run at the same time, read it one after another.
func waitsForLock(database string) (yes bool, err error) {
	listing.Lock()
	defer listing.Unlock()
	time.Sleep(120 * time.Millisecond)
	err = server.root.QueryRow(`SELECT COUNT(*) > 0 FROM information_schema.innodb_trx x JOIN information_schema.processlist p
		ON p.id = x.trx_mysql_thread_id WHERE x.trx_state = 'LOCK WAIT' AND p.db = ?`, database).Scan(&yes)
	return yes, err
}

const otherPassword = "UPDATE users SET password = 'argon2id 8 1 1 00 00' WHERE name = 'anna'"

func TestLoginWhilePasswordChanges(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]string{
		"another password": otherPassword,
		"disabled account": "UPDATE users SET disabled = TRUE WHERE name = 'anna'",
	} {
		a := newTestApp(t)
		h := a.server().Handler
		w := a.during([]string{change}, func() *httptest.ResponseRecorder {
			return send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword))
		})
		wantStatus(t, what, w, http.StatusUnauthorized)
		if n := a.count("SELECT COUNT(*) FROM sessions"); n != 0 || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: the old password still opened a session", what)
		}
	}
}

// The other change can be one on the page of the account, or with a link in an e-mail.
func TestTwoPasswordChanges(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	cookie, err := a.session("anna")
	if err != nil {
		t.Fatal(err)
	}
	w := a.during([]string{otherPassword}, func() *httptest.ResponseRecorder {
		return send(h, "192.0.2.1", "/account/password", url.Values{"current": {testPassword}, "new": {"another long password"}}, cookie)
	})
	wantStatus(t, "the second change", w, http.StatusUnprocessableEntity)
	if n := a.count("SELECT COUNT(*) FROM users WHERE name = 'anna' AND password = 'argon2id 8 1 1 00 00'"); n != 1 {
		t.Error("the second change replaced the first one, although its current password was no longer right")
	}
}

func TestLinkWhilePasswordChanges(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	link, err := a.newLink(t.Context(), emailOf("anna"))
	if err != nil {
		t.Fatal(err)
	}
	// This is what a change of the password does, see endLogins.
	w := a.during([]string{otherPassword, "DELETE FROM mail_links"}, func() *httptest.ResponseRecorder {
		return send(h, "192.0.2.1", strings.TrimPrefix(link, "https://"+testHost), url.Values{"password": {"another long password"}})
	})
	wantStatus(t, "the link", w, http.StatusNotFound)
	if n := a.count("SELECT COUNT(*) FROM users WHERE name = 'anna' AND password = 'argon2id 8 1 1 00 00'"); n != 1 {
		t.Error("a link from before the change replaced the new password")
	}
}

// A session that ends while its request is on the way must not leave a door open: no API token, no shared
// note, and no other administrator.
func TestLoginEndsDuringRequest(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		user    string
		address func(a *testApp) string
		form    url.Values
		change  []string
		trace   string // counts what must not be there
	}{
		"new token, password changes": {
			"anna", func(*testApp) string { return "/account/tokens" }, url.Values{"name": {"mine"}},
			[]string{otherPassword, "DELETE FROM sessions"}, "SELECT COUNT(*) FROM tokens",
		},
		"shared note, password changes": {
			"anna", func(a *testApp) string {
				p, err := a.newNote("anna", "note")
				if err != nil {
					a.t.Fatal(err)
				}
				return "/notes/" + p["id"] + "/share"
			}, url.Values{},
			[]string{otherPassword, "DELETE FROM sessions"}, "SELECT COUNT(*) FROM notes WHERE share_hash IS NOT NULL",
		},
		"new administrator, session ends": {
			"root", func(a *testApp) string { return "/admin/users/" + a.ids["ben"] + "/role" }, url.Values{"role": {"admin"}},
			[]string{"UPDATE users SET password = '' WHERE name = 'root'", "DELETE FROM sessions"}, "SELECT COUNT(*) FROM users WHERE name = 'ben' AND role = 'admin'",
		},
		"new administrator, role taken away": {
			"root", func(a *testApp) string { return "/admin/users/" + a.ids["ben"] + "/role" }, url.Values{"role": {"admin"}},
			[]string{"UPDATE users SET role = 'user' WHERE name = 'root'"}, "SELECT COUNT(*) FROM users WHERE name = 'ben' AND role = 'admin'",
		},
	} {
		a := newTestApp(t)
		b, address := a.as(a.server().Handler, c.user), c.address(a)
		w := a.during(c.change, func() *httptest.ResponseRecorder { return b.do(address, c.form) })
		wantStatus(t, what, w, http.StatusForbidden)
		if n := a.count(c.trace); n != 0 {
			t.Errorf("%s: the request still had an effect", what)
		}
	}
}

// Two administrators take the role from each other, or disable each other, at the same time. One must be left.
func TestTwoAdministrators(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	for i := range 20 {
		if _, err := a.db.Exec("UPDATE users SET role = 'admin', disabled = FALSE WHERE name IN ('anna', 'root')"); err != nil {
			t.Fatal(err)
		}
		action, form := "/role", url.Values{"role": {"user"}}
		if i%2 == 1 {
			action, form = "/disable", url.Values{"disabled": {"yes"}}
		}
		var wg sync.WaitGroup
		codes := map[string]*httptest.ResponseRecorder{"anna": nil, "root": nil}
		var mu sync.Mutex
		anna, root := a.as(h, "anna"), a.as(h, "root") // both, before one of them loses the login
		for me, b := range map[string]*browser{"anna": anna, "root": root} {
			other := map[string]string{"anna": "root", "root": "anna"}[me]
			wg.Go(func() {
				w := b.do("/admin/users/"+a.ids[other]+action, form)
				mu.Lock()
				defer mu.Unlock()
				codes[me] = w
			})
		}
		wg.Wait()
		if n := a.count("SELECT COUNT(*) FROM users WHERE role = 'admin' AND NOT disabled"); n != 1 {
			t.Errorf("%d administrators are left after %s", n, action)
		}
		for me, w := range codes {
			// The slower one is too late: guard, or the second look, finds that the role or the login is gone.
			if w.Code != 303 && w.Code != 401 && w.Code != 403 {
				t.Errorf("%s: status %d", me, w.Code)
			}
		}
	}
}
