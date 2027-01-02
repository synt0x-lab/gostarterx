package app

import (
	"bytes"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// These tests are about what the attacks of TestSecurity do not try.

// send sends a request as a browser on this site does. Without a form, it is a GET.
func send(h http.Handler, from, address string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	method := http.MethodGet
	if form != nil {
		method = http.MethodPost
	}
	r := httptest.NewRequest(method, "https://"+testHost+address, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = from + ":1234"
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func wantStatus(t testing.TB, what string, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Errorf("%s: status %d, want %d", what, w.Code, want)
	}
}

func (a *testApp) count(query string, args ...any) (n int) {
	a.t.Helper()
	if err := a.db.QueryRow(query, args...).Scan(&n); err != nil {
		a.t.Fatal(err)
	}
	return n
}

// schema is the name of the database, for what only the owner of the tables may do.
func (a *testApp) schema() (name string) {
	a.t.Helper()
	if err := a.db.QueryRow("SELECT DATABASE()").Scan(&name); err != nil {
		a.t.Fatal(err)
	}
	return name
}

// log counts the entries of the audit log. Only the owner of the tables can read it.
func (a *testApp) log(action, about string) (n int) {
	a.t.Helper()
	err := server.root.QueryRow("SELECT COUNT(*) FROM "+a.schema()+".audit_log WHERE action = ? AND about = ?", action, about).Scan(&n)
	if err != nil {
		a.t.Fatal(err)
	}
	return n
}

func credentials(email, password string) url.Values {
	return url.Values{"email": {email}, "password": {password}}
}

func TestRouteWithoutRule(t *testing.T) {
	a := New(nil, Config{PublicURL: &url.URL{Scheme: "https", Host: testHost}})
	a.endpoints = append(a.endpoints, endpoint{"GET /new", access.Rule{}, a.nothing})
	if _, err := a.Server(""); err == nil || !strings.Contains(err.Error(), "GET /new") {
		t.Errorf("the application starts with a route that has no rule: %v", err)
	}
}

// Without Config.Log, the application writes to the log of the program.
func TestWithoutLog(t *testing.T) {
	a := New(nil, Config{PublicURL: &url.URL{Scheme: "https", Host: testHost}})
	if a.Log != slog.Default() {
		t.Error("the application does not use the log of the program")
	}
	if _, err := a.Server(""); err != nil {
		t.Error(err)
	}
}

func TestLoginLimits(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.limits = limits{perIP: 8, perPair: 3, perAccount: 5}
	h := a.server().Handler
	try := func(what, ip, email, password string, want int) {
		t.Helper()
		wantStatus(t, what, send(h, ip, "/login", credentials(email, password)), want)
	}
	// An account and an address that nobody has are treated alike.
	for _, email := range []string{emailOf("anna"), "nobody@example.test"} {
		for range 3 {
			try("wrong password", "192.0.2.1", email, "wrong", http.StatusUnauthorized)
		}
		try("one try too many", "192.0.2.1", email, "wrong", http.StatusTooManyRequests)
	}
	try("another account, but the IP is over its limit", "192.0.2.1", emailOf("ben"), testPassword, http.StatusTooManyRequests)
	for range 5 { // these must not count against anna
		try("from the blocked IP", "192.0.2.1", emailOf("anna"), "wrong", http.StatusTooManyRequests)
	}
	try("the owner from elsewhere", "192.0.2.2", emailOf("anna"), testPassword, http.StatusSeeOther)
	try("the last try for this account", "192.0.2.3", emailOf("anna"), "wrong", http.StatusUnauthorized)
	try("the limit of the account", "192.0.2.4", emailOf("anna"), testPassword, http.StatusTooManyRequests)
	// Two addresses of one IPv6 network count as one.
	for i, ip := range []string{"[2001:db8::1]", "[2001:db8::2]", "[2001:db8::3]", "[2001:db8::4]"} {
		want := http.StatusUnauthorized
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		try("IPv6", ip, "somebody@example.test", "wrong", want)
	}
}

// Behind a proxy, every user must have a limit of their own, and a forged header must not give a new one.
func TestLoginLimitBehindProxy(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.Proxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}
	a.limits.perIP = 2
	h := a.server().Handler
	forged := ""
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-For", forged+strings.TrimSuffix(r.RemoteAddr, ":1234"))
		r.RemoteAddr = "10.0.0.5:1"
		h.ServeHTTP(w, r)
	})
	wrong := credentials(emailOf("anna"), "wrong")
	for _, want := range []int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusTooManyRequests} {
		wantStatus(t, "one user", send(proxy, "192.0.2.1", "/login", wrong), want)
	}
	wantStatus(t, "another user", send(proxy, "192.0.2.2", "/login", credentials(emailOf("anna"), testPassword)), http.StatusSeeOther)
	forged = "198.51.100.9, "
	wantStatus(t, "the first user with a forged header", send(proxy, "192.0.2.1", "/login", wrong), http.StatusTooManyRequests)
}

func TestProxyHint(t *testing.T) {
	var log bytes.Buffer
	a := &App{Config: Config{Log: slog.New(slog.NewTextHandler(&log, nil))}}
	r := httptest.NewRequest("GET", "/", nil)
	a.clientIP(r)
	if log.Len() != 0 {
		t.Errorf("a hint without the header: %s", &log)
	}
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	for range 3 {
		a.clientIP(r)
	}
	if n := strings.Count(log.String(), "TRUSTED_PROXY"); n != 1 {
		t.Errorf("%d hints, want one", n)
	}
}

func TestClientIP(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	for _, c := range []struct {
		name, from string
		proxies    []netip.Prefix
		forwarded  []string // one for each header
		want       string
	}{
		{"no proxy", "192.0.2.1:1", nil, nil, "192.0.2.1"},
		{"no proxy, forged header", "192.0.2.1:1", nil, []string{"198.51.100.9"}, "192.0.2.1"},
		{"not from the proxy, forged header", "192.0.2.1:1", proxies, []string{"198.51.100.9"}, "192.0.2.1"},
		{"through the proxy", "10.0.0.5:1", proxies, []string{"192.0.2.1"}, "192.0.2.1"},
		{"through the proxy, forged entry in front", "10.0.0.5:1", proxies, []string{"198.51.100.9, 192.0.2.1"}, "192.0.2.1"},
		{"forged entry in a header of its own", "10.0.0.5:1", proxies, []string{"198.51.100.9", "192.0.2.1"}, "192.0.2.1"},
		{"forged entry that looks like the proxy", "10.0.0.5:1", proxies, []string{"10.0.0.7, 192.0.2.1"}, "192.0.2.1"},
		{"two proxies", "10.0.0.5:1", proxies, []string{"198.51.100.9, 192.0.2.1, 10.0.0.6"}, "192.0.2.1"},
		{"no header", "10.0.0.5:1", proxies, nil, "10.0.0.5"},
		{"not an address", "10.0.0.5:1", proxies, []string{"192.0.2.1, unknown"}, "10.0.0.5"},
		{"IPv4 written as IPv6", "[::ffff:10.0.0.5]:1", proxies, []string{"::ffff:192.0.2.1"}, "192.0.2.1"},
		{"IPv6", "[fd00::1]:1", proxies, []string{"2001:db8::7"}, "2001:db8::7"},
	} {
		a := &App{Config: Config{Proxies: c.proxies, Log: slog.New(slog.DiscardHandler)}}
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.from
		r.Header["X-Forwarded-For"] = c.forwarded
		if got := a.clientIP(r).String(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestSessionsThatAreOver(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	first := send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword)).Result().Cookies()
	wantStatus(t, "with the session", send(h, "192.0.2.1", "/account", nil, first...), http.StatusOK)
	// The rows are made anew, because "app" may not change them.
	old := "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, UTC_TIMESTAMP(6) - INTERVAL 1 SECOND)"
	if _, err := a.insert(old, hashOf("old"), a.ids["ben"]); err != nil {
		t.Fatal(err)
	}
	expired := &http.Cookie{Name: cookieName, Value: "old"}
	wantStatus(t, "with a session that is over", send(h, "192.0.2.1", "/account", nil, expired), http.StatusSeeOther)
	send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword))
	if n := a.count("SELECT COUNT(*) FROM sessions WHERE expires_at <= UTC_TIMESTAMP(6)"); n != 0 {
		t.Errorf("%d sessions that are over are still there after a login", n)
	}
	if n := a.count("SELECT COUNT(*) FROM sessions"); n != 2 {
		t.Errorf("%d sessions, want the two of anna", n)
	}
}

// Whatever ends a login ends only the right ones. An attack would not notice too many.
func TestOthersStaySignedIn(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, other, ben := a.as(h, "anna"), a.as(h, "anna"), a.as(h, "ben")
	secret, err := a.token("ben", false)
	if err != nil {
		t.Fatal(err)
	}
	link, err := a.newLink(t.Context(), emailOf("ben"))
	if err != nil {
		t.Fatal(err)
	}
	script, visitor := &browser{testApp: a, h: h, token: secret}, &browser{testApp: a, h: h}
	benIsIn := func() {
		t.Helper()
		ben.want(200, "/account", nil)
		script.want(200, "/notes", nil)
		visitor.want(200, strings.TrimPrefix(link, "https://"+testHost), nil)
	}

	if out := anna.do("/logout", url.Values{}).Result().Cookies(); len(out) != 1 || out[0].Name != cookieName || out[0].MaxAge >= 0 {
		t.Errorf("the logout does not delete the cookie: %v", out)
	}
	anna.want(303, "/account", nil) // to the login
	other.want(200, "/account", nil)
	benIsIn()
	other.want(303, "/account/password", url.Values{"current": {testPassword}, "new": {newPassword}})
	benIsIn()
	if _, err := a.newLink(t.Context(), emailOf("anna")); err != nil {
		t.Fatal(err)
	}
	benIsIn()

	// The page for administrators also deletes the logins. An account that somebody disables in the database is closed too.
	if _, err := a.db.Exec("UPDATE users SET disabled = TRUE WHERE name = 'ben'"); err != nil {
		t.Fatal(err)
	}
	ben.want(303, "/account", nil)
	script.want(401, "/notes", nil)
	visitor.want(404, strings.TrimPrefix(link, "https://"+testHost), nil)
}

func TestPasswordLink(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	link := func(email string) string {
		l, err := a.newLink(t.Context(), email)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(l, "https://"+testHost)
	}
	post := func(what, link, name, password string, want int) {
		t.Helper()
		wantStatus(t, what, send(h, "192.0.2.1", link, url.Values{"name": {name}, "password": {password}}), want)
	}
	const next = "another long password"

	l := link("new@example.test")
	wantStatus(t, "open the link", send(h, "192.0.2.1", l, nil), http.StatusOK)
	post("no name", l, "", next, http.StatusUnprocessableEntity)
	post("short password", l, "New", "short", http.StatusUnprocessableEntity)
	post("new account", l, "New", next, http.StatusSeeOther)
	post("used twice", l, "New", next, http.StatusNotFound)
	wantStatus(t, "sign in", send(h, "192.0.2.1", "/login", credentials("new@example.test", next)), http.StatusSeeOther)

	before := send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword)).Result().Cookies()
	post("account that exists", link(emailOf("anna")), "Somebody else", next, http.StatusSeeOther)
	if n := a.count("SELECT COUNT(*) FROM users WHERE email = ? AND name = 'anna' AND role = 'user'", emailOf("anna")); n != 1 {
		t.Error("the link changed the name or the role of the account")
	}
	wantStatus(t, "a session from before", send(h, "192.0.2.1", "/account", nil, before...), http.StatusSeeOther)
	wantStatus(t, "old password", send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword)), http.StatusUnauthorized)

	older := link("two@example.test")
	newer := link("two@example.test")
	post("the older of two links", older, "Two", next, http.StatusNotFound)
	post("the newer of two links", newer, "Two", next, http.StatusSeeOther)

	disabled := link(emailOf("ben"))
	if _, err := a.db.Exec("UPDATE users SET disabled = TRUE WHERE email = ?", emailOf("ben")); err != nil {
		t.Fatal(err)
	}
	post("disabled account", disabled, "Ben", next, http.StatusNotFound)
	wantStatus(t, "disabled account signs in", send(h, "192.0.2.1", "/login", credentials(emailOf("ben"), testPassword)), http.StatusUnauthorized)

	id, err := a.insert("INSERT INTO mail_links (email, code_hash, expires_at) VALUES ('late@example.test', ?, UTC_TIMESTAMP(6))", hashOf("late"))
	if err != nil {
		t.Fatal(err)
	}
	post("link that is over", "/password/"+id+"?code=late", "Late", next, http.StatusNotFound)
	send(h, "192.0.2.1", "/login", credentials("new@example.test", next))
	if n := a.count("SELECT COUNT(*) FROM mail_links WHERE email = 'late@example.test'"); n != 0 {
		t.Error("a link that is over is still there after a login")
	}
}

func TestPasswordLinkWorksOnce(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	for range 10 {
		link, err := a.newLink(t.Context(), "new@example.test")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var worked atomic.Int32
		for range 8 {
			wg.Go(func() {
				w := send(h, "192.0.2.1", strings.TrimPrefix(link, "https://"+testHost), url.Values{"name": {"New"}, "password": {testPassword}})
				if w.Code == http.StatusSeeOther {
					worked.Add(1)
				} else if w.Code != http.StatusNotFound {
					t.Errorf("status %d", w.Code)
				}
			})
		}
		wg.Wait()
		if n := worked.Load(); n != 1 {
			t.Fatalf("one link worked %d times", n)
		}
	}
}

func TestMakeAdmin(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	if link, err := a.MakeAdmin(t.Context(), "Anna@example.test"); err != nil || link != "" {
		t.Errorf("an account with a password: link %q, error %v", link, err)
	}
	if n := a.log("role admin by command", emailOf("anna")); n != 1 {
		t.Errorf("%d entries in the audit log, want one", n)
	}
	link, err := a.MakeAdmin(t.Context(), "first@example.test")
	if err != nil || link == "" {
		t.Fatalf("a new account: link %q, error %v", link, err)
	}
	wantStatus(t, "sign in without a password", send(h, "192.0.2.1", "/login", credentials("first@example.test", "")), http.StatusUnauthorized)
	form := url.Values{"name": {"First"}, "password": {testPassword}}
	wantStatus(t, "choose the password", send(h, "192.0.2.1", strings.TrimPrefix(link, "https://"+testHost), form), http.StatusSeeOther)
	for _, email := range []string{"first@example.test", emailOf("anna")} {
		cookies := send(h, "192.0.2.1", "/login", credentials(email, testPassword)).Result().Cookies()
		wantStatus(t, email+" opens the page for administrators", send(h, "192.0.2.1", "/admin/users", nil, cookies...), http.StatusOK)
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.limits.perPair = 3
	h := a.server().Handler
	cookie, err := a.session("anna")
	if err != nil {
		t.Fatal(err)
	}
	link, err := a.newLink(t.Context(), emailOf("anna"))
	if err != nil {
		t.Fatal(err)
	}
	change := func(what, current, next string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := send(h, "192.0.2.1", "/account/password", url.Values{"current": {current}, "new": {next}}, cookie)
		wantStatus(t, what, w, want)
		return w
	}
	const next = "another long password"
	change("wrong current password", "wrong", next, http.StatusUnprocessableEntity)
	change("short new password", testPassword, "short", http.StatusUnprocessableEntity)
	w := change("the right one", testPassword, next, http.StatusSeeOther)
	wantStatus(t, "a link from before", send(h, "192.0.2.1", strings.TrimPrefix(link, "https://"+testHost), nil), http.StatusNotFound)
	wantStatus(t, "the session from before", send(h, "192.0.2.1", "/account", nil, cookie), http.StatusSeeOther)
	if t.Failed() {
		return // there may be no new session
	}
	cookie = w.Result().Cookies()[0]
	wantStatus(t, "the new session", send(h, "192.0.2.1", "/account", nil, cookie), http.StatusOK)
	change("one try too many", next, testPassword, http.StatusTooManyRequests)
}

// The largest note must fit into a form, with letters that need several bytes, and a longer one must get an
// answer that says why.
func TestLongestNote(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	cookie, err := a.session("anna")
	if err != nil {
		t.Fatal(err)
	}
	title := strings.Repeat("字", 200)
	for _, letter := range []string{"a", "é", "ж", "字", "😀"} {
		longest := strings.Repeat(letter, maxText/len(letter))
		w := send(h, "192.0.2.1", "/notes", url.Values{"title": {title}, "text": {longest}}, cookie)
		wantStatus(t, "the longest text of "+letter, w, http.StatusSeeOther)
		if n := a.count("SELECT COUNT(*) FROM notes WHERE title = ? AND text = ?", title, longest); n != 1 {
			t.Errorf("the longest text of %s was not saved as it is", letter)
		}
		w = send(h, "192.0.2.1", "/notes", url.Values{"title": {title}, "text": {longest + letter}}, cookie)
		wantStatus(t, "one more "+letter, w, http.StatusUnprocessableEntity)
		if !strings.Contains(w.Body.String(), "The text is too long.") {
			t.Errorf("one more %s: the answer does not say what is wrong", letter)
		}
	}
}

func TestCleanEmail(t *testing.T) {
	for in, want := range map[string]string{
		"Anna@Example.TEST": "anna@example.test", "ánna@example.test": "", "аnna@example.test": "", // a Cyrillic а
		"anna@exämple.test": "", "anna": "", "": "", "Anna <anna@example.test>": "", "a@b.test, c@d.test": "",
		"anna@example.test\r\nBcc: x@example.test": "", strings.Repeat("a", 250) + "@example.test": "",
	} {
		if got, err := cleanEmail(in); got != want || (err == nil) != (want != "") {
			t.Errorf("cleanEmail(%q) = %q, %v", in, got, err)
		}
	}
}

// A link to the login can name the page that comes after it. It must not lead to another website, neither from the
// form that the page shows nor from the answer to the login.
func TestLocalPath(t *testing.T) {
	t.Parallel()
	h := newTestApp(t).server().Handler
	inForm := regexp.MustCompile(`name="next" value="([^"]*)"`)
	for next, want := range map[string]string{
		"/notes/7?a=b": "/notes/7?a=b", "/notes?a=b#top": "/notes?a=b#top", "/notes#top": "/notes#top",
		"": "/notes", "notes": "/notes", "https://evil.example": "/notes", "//evil.example": "/notes", "javascript:alert(1)": "/notes",
		`/\evil.example`: "/notes", "/\t/evil.example": "/notes",
		// http.Redirect makes "/\t/evil.example" of these, and a browser leaves the tab out.
		"/#/../\t/evil.example": "/notes", "/x#/../../\t/evil.example": "/notes",
	} {
		page := send(h, "192.0.2.1", "/login?next="+url.QueryEscape(next), nil).Body.String()
		if got := inForm.FindStringSubmatch(page); got == nil || html.UnescapeString(got[1]) != want {
			t.Errorf("GET /login with next %q: the form has %q, want %q", next, got, want)
		}
		form := credentials(emailOf("anna"), testPassword)
		form.Set("next", next)
		w := send(h, "192.0.2.1", "/login", form)
		wantStatus(t, "POST /login", w, http.StatusSeeOther)
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("POST /login with next %q leads to %q, want %q", next, got, want)
		}
	}
}

func TestStoredPassword(t *testing.T) {
	a := New(nil, Config{PublicURL: &url.URL{}})
	one, err := a.hashPassword(t.Context(), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	two, _ := a.hashPassword(t.Context(), testPassword)
	if !strings.HasPrefix(one, "argon2id 65536 3 2 ") || one == two {
		t.Errorf("wrong cost, or the same salt twice: %s, %s", one, two)
	}
	a.hash = hashCost{memory: 8, rounds: 1, threads: 1} // a later change of the cost
	for password, want := range map[string]bool{testPassword: true, "wrong": false, "": false} {
		if ok, err := a.checkPassword(t.Context(), password, one); ok != want || err != nil {
			t.Errorf("password %q: %v, %v", password, ok, err)
		}
	}
}

// The account of the application must not be able to change tables or to hide what was done.
// Each file in the folder migrations runs once, also if others ran before.
func TestMigrate(t *testing.T) {
	t.Parallel()
	db := newDB(t)
	var name string
	if err := db.QueryRow("SELECT DATABASE()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	address := name + ":test@tcp(" + server.address + ")/" + name
	if err := Migrate(t.Context(), address); err != nil {
		t.Errorf("the second time: %v", err)
	}
	if _, err := server.root.Exec("UPDATE " + name + ".migrations SET name = 'migrations/000_other.sql' WHERE name = 'migrations/001_first.sql'"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), address); err == nil || !strings.Contains(err.Error(), "'users' already exists") {
		t.Errorf("a file that did not run yet was left out: %v", err)
	}
}

// A database from before the teams keeps everything, and each note belongs to the same user as before.
func TestMigrateWithNotes(t *testing.T) {
	t.Parallel()
	name := emptyDB(t)
	address := name + ":test@tcp(" + server.address + ")/" + name
	db, err := open(t.Context(), address, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	first, err := migrations.ReadFile("migrations/001_first.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"CREATE TABLE migrations (name VARCHAR(200) PRIMARY KEY)", "INSERT INTO migrations VALUES ('migrations/001_first.sql')", string(first),
		"INSERT INTO users (id, email, name, password, created_at) VALUES (1, 'anna@example.test', 'anna', '', NOW()), (2, 'ben@example.test', 'ben', '', NOW())",
		"INSERT INTO notebooks (id, owner_id, name) VALUES (1, 1, 'Travel'), (2, 2, 'Travel')",
		"INSERT INTO notes (id, owner_id, notebook_id, title, text, share_hash) VALUES (1, 1, 1, 'Tickets', 'árvíz', NULL), (2, 2, NULL, 'Hotel', '', REPEAT('x', 32))",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(t.Context(), address); err != nil {
		t.Fatal(err)
	}
	var notes, books string
	err = db.QueryRow(`SELECT (SELECT GROUP_CONCAT(CONCAT_WS('|', id, owner_id, IFNULL(team_id, '-'), IFNULL(notebook_id, '-'), title, text, IFNULL(share_hash, '-')) ORDER BY id) FROM notes),
		(SELECT GROUP_CONCAT(CONCAT_WS('|', id, owner_id, IFNULL(team_id, '-'), name) ORDER BY id) FROM notebooks)`).Scan(&notes, &books)
	if err != nil {
		t.Fatal(err)
	}
	if want := "1|1|-|1|Tickets|árvíz|-,2|2|-|-|Hotel||" + strings.Repeat("x", 32); notes != want {
		t.Errorf("the notes are %s, want %s", notes, want)
	}
	if want := "1|1|-|Travel,2|2|-|Travel"; books != want {
		t.Errorf("the notebooks are %s, want %s", books, want)
	}

	// Exactly one owner, also if the application forgets it.
	if _, err := db.Exec("INSERT INTO teams (id, name) VALUES (1, 'red')"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO notes (title, text) VALUES ('of nobody', '')", "INSERT INTO notes (owner_id, team_id, title, text) VALUES (1, 1, 'of two', '')",
		"UPDATE notes SET team_id = 1", "UPDATE notes SET owner_id = NULL",
		"INSERT INTO notebooks (name) VALUES ('of nobody')", "INSERT INTO notebooks (owner_id, team_id, name) VALUES (1, 1, 'of two')",
	} {
		if _, err := db.Exec(q); err == nil || !strings.Contains(err.Error(), "_has_one_owner") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestDatabaseRights(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	for _, q := range []string{"DROP TABLE notes", "CREATE TABLE x (i INT)", "DELETE FROM users", "SELECT * FROM audit_log",
		"UPDATE audit_log SET action = ''", "DELETE FROM audit_log"} {
		if _, err := a.db.Exec(q); err == nil || !strings.Contains(err.Error(), "denied") {
			t.Errorf("%s: %v", q, err)
		}
	}
	// With several statements in one query, an SQL injection could do much more.
	if _, err := a.db.Exec("SELECT 1; SELECT 2"); err == nil {
		t.Error("the application can send two statements at once")
	}
}

// The Content-Security-Policy switches off scripts and styles inside a page and everything from other sites.
// The browser does not tell the user, so no page may have them.
func TestPagesFitThePolicy(t *testing.T) {
	switchedOff := regexp.MustCompile(`(?i)<(script|style|iframe|base)\b|\s(style|on[a-z]+)\s*=|javascript:|\s(src|href|action)\s*=\s*["']?\s*(https?:)?//`)
	names, err := files.ReadDir("pages")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range names {
		text, err := files.ReadFile("pages/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if part := switchedOff.Find(text); part != nil {
			t.Errorf("%s has %q", f.Name(), part)
		}
	}
}
