package app

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// browser is somebody who uses the application, with a cookie or an API token.
type browser struct {
	*testApp
	h      http.Handler
	cookie *http.Cookie
	token  string
}

func (a *testApp) as(h http.Handler, name string) *browser {
	a.t.Helper()
	c, err := a.session(name)
	if err != nil {
		a.t.Fatal(err)
	}
	return &browser{testApp: a, h: h, cookie: c}
}

func (b *browser) do(address string, form url.Values) *httptest.ResponseRecorder {
	if b.cookie != nil {
		return send(b.h, "192.0.2.1", address, form, b.cookie)
	}
	return send(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+b.token)
		b.h.ServeHTTP(w, r)
	}), "192.0.2.1", address, form)
}

// want sends a request and returns the page.
func (b *browser) want(status int, address string, form url.Values) string {
	b.t.Helper()
	w := b.do(address, form)
	wantStatus(b.t, address, w, status)
	return w.Body.String() + w.Header().Get("Location")
}

// find returns the first match in a page.
func find(t *testing.T, pattern, page string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindString(page)
	if m == "" {
		t.Fatalf("no %s in %s", pattern, page)
	}
	return m
}

const newPassword = "another long password"

func TestTokens(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	ben := a.as(h, "ben")
	ben.want(200, "/account/tokens", url.Values{"name": {"token of ben"}})
	newToken := func(b *browser, may string) *browser {
		page := b.want(200, "/account/tokens", url.Values{"name": {"script"}, "may": {may}})
		return &browser{testApp: a, h: h, token: find(t, `gsx_[A-Z2-7]{26}`, page)}
	}

	anna := a.as(h, "anna")
	reads, writes := newToken(anna, "anything"), newToken(anna, "write")
	reads.want(200, "/notes", nil)
	reads.want(403, "/notes", url.Values{"title": {"x"}})
	writes.want(303, "/notes", url.Values{"title": {"x"}})
	remove := func(b *browser, address string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, "https://"+testHost+address, nil)
		r.Header.Set("Authorization", "Bearer "+b.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	note := find(t, `/notes/\d+`, writes.want(303, "/notes", url.Values{"title": {"y"}}))
	wantStatus(t, "DELETE with a token that only reads", remove(reads, note), 403)
	if w := remove(writes, note); w.Code != 204 || w.Body.Len() != 0 {
		t.Errorf("DELETE: status %d, %s", w.Code, w.Body)
	}
	wantStatus(t, "DELETE again", remove(writes, note), 404)

	list := anna.want(200, "/account/tokens", nil)
	if strings.Contains(list, "token of ben") || strings.Contains(list, reads.token) {
		t.Errorf("the list has a token of somebody else, or a secret: %s", list)
	}
	first := find(t, `/account/tokens/\d+/delete`, list)
	ben.want(404, first, url.Values{})
	anna.want(303, first, url.Values{})
	reads.want(401, "/notes", nil) // and no redirect to the login

	// Everything that changes the password or disables the account deletes the tokens for ever.
	anna.want(303, "/account/password", url.Values{"current": {testPassword}, "new": {newPassword}})
	writes.want(401, "/notes", nil)
	anna = a.as(h, "anna")
	writes = newToken(anna, "write")
	link, err := a.newLink(t.Context(), emailOf("anna"))
	if err != nil {
		t.Fatal(err)
	}
	(&browser{testApp: a, h: h}).want(303, strings.TrimPrefix(link, "https://"+testHost), url.Values{"password": {newPassword}})
	writes.want(401, "/notes", nil)

	anna = a.as(h, "anna")
	writes = newToken(anna, "write")
	for _, disabled := range []string{"yes", "no"} { // after "no", the account works again, but no old login
		if err := a.asRoot(h, "anna", "disable", url.Values{"disabled": {disabled}}); err != nil {
			t.Fatal(err)
		}
		writes.want(401, "/notes", nil)
		anna.want(303, "/account", nil)
	}
	a.as(h, "anna").want(200, "/account", nil)

	_, err = a.insert(`INSERT INTO tokens (owner_id, name, may_write, token_hash, expires_at)
		VALUES (?, 'old', TRUE, ?, UTC_TIMESTAMP(6) - INTERVAL 1 SECOND)`, a.ids["anna"], hashOf("old"))
	if err != nil {
		t.Fatal(err)
	}
	(&browser{testApp: a, h: h, token: "old"}).want(401, "/notes", nil)
	if list := a.as(h, "anna").want(200, "/account/tokens", nil); strings.Contains(list, "old, reads") {
		t.Errorf("the list has a token that is over: %s", list)
	}
	send(h, "192.0.2.1", "/login", credentials(emailOf("ben"), testPassword))
	if n := a.count("SELECT COUNT(*) FROM tokens WHERE name = 'old'"); n != 0 {
		t.Error("a token that is over is still there after a login")
	}
}

func TestShare(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, visitor := a.as(h, "anna"), &browser{testApp: a, h: h}
	at := find(t, `/notes/\d+`, anna.want(303, "/notes", url.Values{"title": {"for all"}, "text": {"the <text> of the note"}}))
	share := func() string {
		return find(t, `/shared/\d+\?code=[A-Z2-7]{26}`, anna.want(200, at+"/share", url.Values{}))
	}
	first := share()
	if page := visitor.want(200, first, nil); !strings.Contains(page, "for all") || !strings.Contains(page, "the &lt;text&gt; of the note") {
		t.Errorf("the shared page does not show the note: %s", page)
	}
	second := share()
	visitor.want(404, first, nil)
	visitor.want(200, second, nil)

	disable := func(value string) {
		if err := a.asRoot(h, "anna", "disable", url.Values{"disabled": {value}}); err != nil {
			t.Fatal(err)
		}
	}
	disable("yes")
	visitor.want(404, second, nil)
	disable("no")
	visitor.want(200, second, nil)
	a.as(h, "anna").want(303, at+"/unshare", url.Values{})
	visitor.want(404, second, nil)
	visitor.want(404, strings.Split(second, "?")[0], nil)
}

// Links that leave the application begin with PublicURL, whatever address the request names. guard refuses
// other hosts, but not another port.
func TestLinksBeginWithPublicURL(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	elsewhere := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = testHost + ":8443"
		h.ServeHTTP(w, r)
	})
	anna := a.as(elsewhere, "anna")
	note := find(t, `/notes/\d+`, anna.want(303, "/notes", url.Values{"title": {"x"}}))
	if page := anna.want(200, note+"/share", url.Values{}); !strings.Contains(page, "<code>https://"+testHost+"/shared/") {
		t.Errorf("the link to the note has another address: %s", page)
	}
	for _, c := range []struct{ page, email, want string }{
		{"/register", "new@example.test", "/password/"}, {"/register", emailOf("ben"), "/forgot"}, {"/forgot", emailOf("ben"), "/password/"},
	} {
		anna.want(200, c.page, url.Values{"email": {c.email}})
		mails := a.settled()
		if text := mails[len(mails)-1].text; !strings.Contains(text, " https://"+testHost+c.want) && !strings.Contains(text, "\nhttps://"+testHost+c.want) {
			t.Errorf("%s: the link in the e-mail has another address: %s", c.page, text)
		}
	}
}

func TestAdministrator(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	root, id := a.as(h, "root"), a.ids["root"]
	// MySQL would take each of these for the number of the own account.
	for _, me := range []string{id, "0" + id, id + ".0", id + "e0", "%20" + id, "+" + id} {
		for path, form := range map[string]url.Values{"/role": {"role": {"user"}}, "/disable": {"disabled": {"yes"}}} {
			if w := root.do("/admin/users/"+me+path, form); w.Code != 422 && w.Code != 404 {
				t.Errorf("own account as %q%s: status %d", me, path, w.Code)
			}
		}
	}
	if n := a.count("SELECT COUNT(*) FROM users WHERE id = ? AND role = 'admin' AND NOT disabled", id); n != 1 {
		t.Error("an administrator changed the own account")
	}
	root.want(422, "/admin/users/"+a.ids["anna"]+"/role", url.Values{"role": {"king"}})
	root.want(404, "/admin/users/999999/role", url.Values{"role": {"admin"}})
	root.want(404, "/admin/users/99999999999999999999999/disable", url.Values{})
	root.want(303, "/admin/users/"+a.ids["anna"]+"/role", url.Values{"role": {"admin"}})
	a.as(h, "anna").want(200, "/admin/users", nil)
}

func TestNotebooks(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, ben := a.as(h, "anna"), a.as(h, "ben")
	for range 2 { // the second time changes nothing
		anna.want(303, "/notebooks", url.Values{"name": {"Travel"}})
	}
	ben.want(303, "/notebooks", url.Values{"name": {"Travel"}})
	list := anna.want(200, "/notebooks", nil)
	if n := strings.Count(list, "Travel"); n != 1 {
		t.Errorf("%d notebooks, want one", n)
	}
	book := find(t, `/notebooks/\d+`, list)
	note := find(t, `/notes/\d+`, anna.want(303, "/notes", url.Values{"title": {"Tickets"}, "owner_id": {a.ids["ben"]}}))
	ben.want(404, note, nil) // the field owner_id has no effect
	anna.want(303, book+note, url.Values{})
	anna.want(303, "/notes", url.Values{"title": {"Somewhere else"}})
	if page := anna.want(200, book, nil); !strings.Contains(page, "Tickets") || strings.Contains(page, "Somewhere else") {
		t.Errorf("the notebook does not have just its own note: %s", page)
	}
	foreign := find(t, `/notebooks/\d+`, ben.want(200, "/notebooks", nil))
	anna.want(404, foreign+note, url.Values{})
	ben.want(404, foreign+note, url.Values{})
}

func upload(t *testing.T, b *browser, file string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	part, err := m.CreateFormFile("file", "notes.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(file))
	_ = m.Close()
	r := httptest.NewRequest(http.MethodPost, "https://"+testHost+"/import", &body)
	r.Header.Set("Content-Type", m.FormDataContentType())
	r.AddCookie(b.cookie)
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	return w
}

func TestExportAndImport(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, ben := a.as(h, "anna"), a.as(h, "ben")
	if got := strings.TrimSpace(anna.want(200, "/export", nil)); got != "[]" {
		t.Errorf("the export without notes is %s", got)
	}
	want := []noteInFile{{"Tickets", "<b>árvíz</b>\r\n\"two\"", "Travel"}, {"Other", "", ""}, {"Hotel", "x", "Travel"}}
	file, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "import", upload(t, anna, string(file)), 303)
	export := anna.want(200, "/export", nil)
	wantStatus(t, "import by somebody else", upload(t, ben, export), 303)
	for _, b := range []*browser{anna, ben} {
		var got []noteInFile
		if err := json.Unmarshal([]byte(b.want(200, "/export", nil)), &got); err != nil || !slices.Equal(got, want) {
			t.Errorf("the export has %v, want %v (%v)", got, want, err)
		}
	}
	for what, c := range map[string]struct {
		file   string
		status int
	}{
		"no JSON":             {"title", 422},
		"the second is wrong": {`[{"title": "good"}, {"title": " "}]`, 422},
		"not a list":          {`{"title": "x"}`, 422},
		"cut off":             {`[{"title": "x"}`, 422},
		"a wrong end":         {`[{"title": "x"}}`, 422},
		"too many":            {"[" + strings.Repeat(`{"title": "x"},`, maxNotes) + `{"title": "x"}]`, 422},
		"too large":           {`[{"title": "` + strings.Repeat("x", maxImport) + `"}]`, 413},
	} {
		wantStatus(t, what, upload(t, anna, c.file), c.status)
	}
	if n := a.count("SELECT COUNT(*) FROM notes WHERE owner_id = ?", a.ids["anna"]); n != len(want) {
		t.Errorf("%d notes after wrong files, want %d", n, len(want))
	}
}

// The largest file has room for more than a million empty notes. They must not all go into memory.
func TestImportStopsEarly(t *testing.T) {
	file := strings.NewReader("[" + strings.Repeat("{},", maxImport/3) + "{}]")
	size := file.Len()
	if _, err := readNotes(file); err == nil || !strings.Contains(err.Error(), "more than 5000 notes") {
		t.Errorf("a file with too many notes: %v", err)
	}
	if read := size - file.Len(); read > size/10 {
		t.Errorf("%d of %d bytes were read", read, size)
	}
}

// After an action, the next page says what was done. The text comes from the application, and not from the address.
func TestTextAfterRedirect(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna")
	to := find(t, `/account\?done=name$`, anna.want(303, "/account", url.Values{"name": {"Anna"}}))
	if page := anna.want(200, to, nil); !strings.Contains(page, "Your name is saved.") {
		t.Errorf("the page does not say what was done: %s", page)
	}
	if page := anna.want(200, "/account?done=You+won", nil); strings.Contains(page, "You won") || strings.Contains(page, `role="status"`) {
		t.Errorf("the page shows a text from the address: %s", page)
	}
}

// A proxy with a password of its own sends "Authorization: Basic" with every request.
func TestPasswordOfProxy(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Basic dGVhbTpzZWNyZXQ=")
		h.ServeHTTP(w, r)
	})
	anna := a.as(proxy, "anna")
	anna.want(200, "/account", nil)
	if to := (&browser{testApp: a, h: h, token: "wrong"}).do("/account", nil); to.Code != 401 {
		t.Errorf("a wrong API token: status %d", to.Code)
	}
	if to := send(proxy, "192.0.2.1", "/account", nil).Header().Get("Location"); to != "/login?next=%2Faccount" {
		t.Errorf("a visitor goes to %q", to)
	}
}

// Whatever a user writes must be text in every page, also in those of other users.
func TestPagesEscapeText(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	const evil = `"><b id=evil>`
	anna, root := a.as(h, "anna"), a.as(h, "root")
	anna.want(303, "/account", url.Values{"name": {evil}})
	anna.want(303, "/notebooks", url.Values{"name": {evil}})
	book := find(t, `/notebooks/\d+`, anna.want(200, "/notebooks", nil))
	note := find(t, `/notes/\d+`, anna.want(303, "/notes", url.Values{"title": {evil}, "text": {"</textarea></pre>" + evil}}))
	anna.want(303, book+note, url.Values{})
	anna.want(200, "/account/tokens", url.Values{"name": {evil}})
	shared := find(t, `/shared/\d+\?code=[A-Z2-7]{26}`, anna.want(200, note+"/share", url.Values{}))
	for _, address := range []string{"/", "/account", "/account/tokens", "/notebooks", book, "/notes", note, shared} {
		page := anna.want(200, address, nil)
		if !strings.Contains(page, "&lt;b id=evil&gt;") || strings.Contains(page, "<b id=evil>") {
			t.Errorf("%s does not show the text as text: %s", address, page)
		}
	}
	if page := root.want(200, "/admin/users", nil); !strings.Contains(page, "&lt;b id=evil&gt;") || strings.Contains(page, "<b id=evil>") {
		t.Errorf("the page for administrators does not show the text as text: %s", page)
	}
	if page := anna.want(200, "/login?next=/"+url.QueryEscape(evil), nil); strings.Contains(page, "<b id=evil>") {
		t.Errorf("the login does not show next as text: %s", page)
	}
}

func TestTextThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna")
	anna.want(303, "/notes", url.Values{"title": {"a\xffb"}, "text": {"\xc3"}})
	if n := a.count("SELECT COUNT(*) FROM notes WHERE title = 'a\uFFFDb'"); n != 1 {
		t.Error("the note was not saved")
	}
}

// TestAuditLog does everything that must be in the log, once, and looks that no secret is there.
func TestAuditLog(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	send(h, "192.0.2.7", "/login", credentials(emailOf("anna"), "wrong password that is long"))
	send(h, "192.0.2.7", "/login", credentials(emailOf("anna"), testPassword))
	anna := a.as(h, "anna")
	secret := find(t, `gsx_[A-Z2-7]{26}`, anna.want(200, "/account/tokens", url.Values{"name": {"script"}}))
	anna.want(303, find(t, `/account/tokens/\d+/delete`, anna.want(200, "/account/tokens", nil)), url.Values{})
	note := find(t, `/notes/\d+`, anna.want(303, "/notes", url.Values{"title": {"x"}}))
	shared := find(t, `[A-Z2-7]{26}`, anna.want(200, note+"/share", url.Values{}))
	anna.want(303, note+"/unshare", url.Values{})
	anna.want(303, "/account/password", url.Values{"current": {testPassword}, "new": {newPassword}})
	link, err := a.newLink(t.Context(), emailOf("ben"))
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "link", send(h, "192.0.2.7", strings.TrimPrefix(link, "https://"+testHost), url.Values{"password": {newPassword}}), 303)
	for _, c := range []struct{ action, field, value string }{{"role", "role", "admin"}, {"disable", "disabled", "yes"}, {"disable", "disabled", "no"}} {
		if err := a.asRoot(h, "ben", c.action, url.Values{c.field: {c.value}}); err != nil {
			t.Fatal(err)
		}
	}

	var name, all string
	if err := a.db.QueryRow("SELECT DATABASE()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	err = server.root.QueryRow(`SELECT GROUP_CONCAT(CONCAT_WS('|', u.name, l.action, l.about, l.ip) ORDER BY l.id SEPARATOR '\n')
		FROM ` + name + ".audit_log l JOIN " + name + ".users u ON u.id = l.user_id").Scan(&all)
	if err != nil {
		t.Fatal(err)
	}
	ben, noteID := "user "+a.ids["ben"], "note "+strings.TrimPrefix(note, "/notes/")
	want := strings.Join([]string{
		"anna|login refused||192.0.2.7", "anna|login||192.0.2.7",
		"anna|token created|script|192.0.2.1", "anna|token deleted|token 1|192.0.2.1",
		"anna|note shared|" + noteID + "|192.0.2.1", "anna|note no longer shared|" + noteID + "|192.0.2.1",
		"anna|password changed||192.0.2.1", "ben|password set with a link||192.0.2.7",
		"root|role admin|" + ben + "|192.0.2.1", "root|account disabled|" + ben + "|192.0.2.1", "root|account enabled|" + ben + "|192.0.2.1",
	}, "\n")
	if all != want {
		t.Errorf("the audit log has\n%s\n\nwant\n%s", all, want)
	}
	for _, s := range []string{testPassword, newPassword, secret, shared, link[strings.Index(link, "code=")+5:]} {
		if strings.Contains(all, s) {
			t.Errorf("the audit log has the secret %q", s)
		}
	}
}
