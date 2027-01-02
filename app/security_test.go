package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/gohardenx/attack"
)

// TestSecurity attacks the application as visitor, as each user and as administrator. When you add a route,
// it needs a line in routes, an entry in Requests below, a proof in TestDefences, and an update of the snapshot.
func TestSecurity(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	s := a.spec(a.server())
	// What each user can do. A rule that is too wide shows only there, because this test reads the same rules.
	s.Snapshot = "testdata/permissions.json"
	attack.Run(t, s)
}

const (
	testHost     = "notes.example.test"
	testPassword = "correct horse battery staple"
)

// testApp is the application with a database of its own and three users: anna, ben, and root, an administrator. Only
// spec adds teams.
type testApp struct {
	*App
	t   testing.TB
	ids map[string]string // of users and teams, by name

	mu    sync.Mutex
	mails []sentMail // instead of sending them
	lines lines      // the log
}

type sentMail struct{ to, subject, text string }

// lines is a log in memory. The attacks read it while the application writes.
type lines struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lines) read() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.text.Bytes()), nil
}

func newTestApp(t testing.TB) *testApp {
	a := &testApp{t: t, ids: map[string]string{}}
	a.App = New(newDB(t), Config{PublicURL: &url.URL{Scheme: "https", Host: testHost}, Send: a.keepMail,
		Log: slog.New(slog.NewTextHandler(&a.lines, nil))})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // a failed test can leave a job that never ends
		defer cancel()
		_ = a.Close(ctx)
		if text, _ := a.lines.read(); t.Failed() && len(text) > 0 {
			t.Logf("the log of the application:\n%s", text)
		}
	})
	a.hash = hashCost{memory: 8, rounds: 1, threads: 1} // fast: these passwords protect nothing
	// The attacks sign in and ask for e-mails often.
	a.limits = limits{perIP: 1e9, perPair: 1e9, perAccount: 1e9, mailsPerIP: 1e9, mailsPerAddress: 1e9}
	a.addUser("anna", "user")
	a.addUser("ben", "user")
	a.addUser("root", "admin")
	return a
}

func (a *testApp) keepMail(to, subject, text string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.mails = append(a.mails, sentMail{to, subject, text})
	return nil
}

func (a *testApp) server() *http.Server {
	a.t.Helper()
	s, err := a.Server(":8080")
	if err != nil {
		a.t.Fatal(err)
	}
	return s
}

// insert adds a row and returns its number.
func (a *testApp) insert(query string, args ...any) (string, error) {
	res, err := a.db.Exec(query, args...)
	if err != nil {
		return "", err
	}
	id, err := res.LastInsertId()
	return strconv.FormatInt(id, 10), err
}

func emailOf(name string) string { return strings.ToLower(name) + "@example.test" }

func (a *testApp) addUser(name, role string) {
	a.t.Helper()
	hash, err := a.hashPassword(context.Background(), testPassword)
	if err == nil {
		a.ids[name], err = a.insert(`INSERT INTO users (email, name, role, password, created_at)
			VALUES (?, ?, ?, ?, UTC_TIMESTAMP(6))`, emailOf(name), name, role, hash)
	}
	if err != nil {
		a.t.Fatal(err)
	}
}

func (a *testApp) session(name string) (*http.Cookie, error) {
	var stored string
	if err := a.db.QueryRow("SELECT password FROM users WHERE id = ?", a.ids[name]).Scan(&stored); err != nil {
		return nil, err
	}
	return startSession(context.Background(), a.db, a.ids[name], stored)
}

// token makes an API token and returns the secret.
func (a *testApp) token(name string, mayWrite bool) (string, error) {
	secret := rand.Text()
	_, err := a.insert(`INSERT INTO tokens (owner_id, name, may_write, token_hash, expires_at)
		VALUES (?, ?, ?, ?, UTC_TIMESTAMP(6) + INTERVAL 1 HOUR)`, a.ids[name], "of "+name, mayWrite, hashOf(secret))
	return secret, err
}

// person is somebody who signs in. Each login of the attacks is a new session, without the password.
func (a *testApp) person(name, role string) attack.Actor {
	return attack.Actor{Name: name, Role: role, Sees: emailOf(name), Login: func() (attack.Auth, error) {
		c, err := a.session(name)
		return func(r *http.Request) error { r.AddCookie(c); return nil }, err
	}}
}

// program uses an API token of a user. It cannot open the page of the account.
func (a *testApp) program(name, owner string, mayWrite bool) attack.Actor {
	role := "read token"
	if mayWrite {
		role = "write token"
	}
	return attack.Actor{Name: name, Role: role, User: owner, Sees: emailOf(owner), LoginCheck: "GET /notes", Login: func() (attack.Auth, error) {
		secret, err := a.token(owner, mayWrite)
		return func(r *http.Request) error { r.Header.Set("Authorization", "Bearer "+secret); return nil }, err
	}}
}

// expire lets every session and API token of a user run out. The application may not change the time of one, so the
// owner of the tables does it.
func (a *testApp) expire(name string) error {
	for table, user := range map[string]string{"sessions": "user_id", "tokens": "owner_id"} {
		_, err := server.root.Exec("UPDATE "+a.schema()+"."+table+" SET expires_at = UTC_TIMESTAMP(6) - INTERVAL 1 SECOND WHERE "+user+" = ?", a.ids[name])
		if err != nil {
			return err
		}
	}
	return nil
}

// asRoot changes a user on the page for administrators.
func (a *testApp) asRoot(h http.Handler, name, action string, form url.Values) error {
	c, err := a.session("root")
	if err != nil {
		return err
	}
	if w := send(h, "192.0.2.1", "/admin/users/"+a.ids[name]+"/"+action, form, c); w.Code != http.StatusSeeOther {
		return fmt.Errorf("%s of %s: status %d", action, name, w.Code)
	}
	return nil
}

func (a *testApp) spec(s *http.Server) attack.Spec {
	a.addTeams()
	// The application only writes to its log if something fails, and an empty log would show nothing. So no e-mail goes out.
	a.Send = func(_, _, _ string) error { return errors.New("the mail server is away") }
	var routes []string
	for _, e := range a.endpoints {
		routes = append(routes, e.pattern)
	}
	form := func(fields url.Values) attack.Request {
		return attack.Request{Body: attack.Form(fields), MaxBody: maxForm}
	}
	login := form(url.Values{"email": {emailOf("anna")}, "password": {testPassword}, "next": {"/notes"}})
	login.RedirectIn = []string{"next"}
	login.AccountIn, login.PasswordIn = "email", "password"

	askForMail := form(url.Values{"email": {emailOf("anna")}})
	askForMail.AccountIn, askForMail.Shows = "email", "Look into your mailbox"

	withCode := map[string]string{"code": "{code}"}
	setPassword := form(url.Values{"name": {"New"}, "password": {testPassword}})
	setPassword.Query, setPassword.Shows = withCode, "/login?done=password"

	editAccount := form(url.Values{"name": {attack.Marker}})
	editAccount.Shows = "done=name"
	editAccount.Extra = []attack.Extra{{Field: "role", Value: "admin", Read: "GET /account", Shows: "role: admin"}}

	// The same password again, so that the next login still works.
	changePassword := form(url.Values{"current": {testPassword}, "new": {testPassword}})
	changePassword.Shows = "done=password"

	addNotebook := form(url.Values{"name": {attack.Marker}})
	addNotebook.Shows = "done=notebook"

	addToken := form(url.Values{"name": {attack.Marker}, "may": {"read"}})
	addToken.Shows = "Your new token"

	addNote := form(url.Values{"title": {attack.Marker}, "text": {"text"}})
	addNote.Shows = "/notes/"
	addTeam := form(url.Values{"name": {attack.Marker}})
	addTeam.Shows = "/teams/"
	addTeamNotebook := addNotebook
	addTeamNote := form(url.Values{"title": {attack.Marker}, "text": {"text"}})
	addTeamNote.Shows = "/notes/"
	invite := form(url.Values{"email": {"new@example.test"}})
	invite.Shows = "done=invited"
	setMemberRole := form(url.Values{"role": {"manager"}})
	setMemberRole.Shows = "done=role"
	deleteTeam := form(url.Values{"name": {"{name}"}})
	deleteTeam.Shows = "done=deleted"

	// Somebody else sees the note if the application takes the owner from the form.
	addNote.Extra = []attack.Extra{{Field: "owner_id", Value: a.ids["ben"], Read: "GET /notes", Shows: emailOf("ben")}}

	importNotes := attack.Request{Shows: "done=import", MaxBody: maxImport, Body: attack.Body{
		ContentType: "multipart/form-data; boundary=x",
		Data: "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.json\"\r\n\r\n" +
			`[{"title": "` + attack.Marker + `"}]` + "\r\n--x--\r\n",
	}}
	disable := func(name string) error { return a.asRoot(s.Handler, name, "disable", url.Values{"disabled": {"yes"}}) }

	return attack.Spec{
		Target:     attack.Server(s).WithHTTPS(),
		Hosts:      []string{testHost},
		Routes:     routes,
		Rules:      a.rules,
		LoginCheck: "GET /account",
		Actors: []attack.Actor{
			in("red", a.person("anna", "user")), in("red", a.person("ben", "user")),
			in("blue", a.person("root", "admin")), in("blue", a.person("carol", "user")),
			in("red", a.program("anna reads", "anna", false)), in("red", a.program("anna writes", "anna", true)),
		},
		Requests: map[string]attack.Request{
			"GET /{$}":               {Shows: "Welcome"},
			"GET /healthz":           {Shows: "ok"},
			"GET /static/style.css":  {Shows: "color-scheme"},
			"GET /login":             {Shows: "E-mail address"},
			"POST /login":            login,
			"GET /register":          {Shows: "Register"},
			"POST /register":         askForMail,
			"GET /forgot":            {Shows: "Forgot the password?"},
			"POST /forgot":           askForMail,
			"GET /password/{id}":     {Query: withCode, Shows: "Choose a password"},
			"POST /password/{id}":    setPassword,
			"GET /account":           {Shows: "Your account"},
			"POST /account":          editAccount,
			"POST /account/password": changePassword,
			"POST /logout":           {Shows: "done=logout"},
			"POST /account/tokens":   addToken,
			"GET /notebooks":         {Shows: "Your notebooks"},
			"POST /notebooks":        addNotebook,
			"POST /notebooks/{notebook}/notes/{note}": {Shows: "/notes/"},
			"GET /notes":                      {Shows: "Your notes"},
			"POST /notes":                     addNote,
			"POST /notes/{id}":                form(url.Values{"title": {attack.Marker}, "text": {"text"}}),
			"POST /notes/{id}/share":          {Shows: "The note is shared"},
			"POST /notes/{id}/unshare":        {Shows: "/notes/"},
			"GET /shared/{id}":                {Query: withCode},
			"GET /teams":                      {Shows: "Your teams"},
			"POST /teams":                     addTeam,
			"GET /teams/{id}":                 {Shows: "Every member reads"},
			"POST /teams/{id}/notes":          addTeamNote,
			"POST /teams/{id}/notebooks":      addTeamNotebook,
			"POST /teams/{id}/leave":          {Shows: "done=left"},
			"POST /teams/{id}/invitations":    invite,
			"POST /teams/{id}/delete":         deleteTeam,
			"POST /members/{id}/role":         setMemberRole,
			"POST /members/{id}/remove":       {Shows: "done=removed"},
			"POST /invitations/{id}/accept":   {Shows: "done=joined"},
			"POST /invitations/{id}/decline":  {Shows: "done=declined"},
			"POST /invitations/{id}/withdraw": {Shows: "done=withdrawn"},
			"GET /export":                     {Shows: "["},
			"POST /import":                    importNotes,
			"GET /admin/users":                {Shows: "All users"},
			"POST /admin/users/{id}/role":     form(url.Values{"role": {"admin"}}),
			"POST /admin/users/{id}/disable":  form(url.Values{"disabled": {"yes"}}),
			"GET /api/":                       {Params: attack.Params{attack.Tail: "notes"}, Shows: "anything"},
		},
		Objects: map[string]attack.Object{
			"note":     {New: a.newNote, Missing: attack.Params{"id": "999999"}, Read: "GET /notes/{id}", Owners: everybody},
			"notebook": {New: a.newNotebook, Missing: attack.Params{"id": "999999"}, Read: "GET /notebooks/{id}", Owners: everybody},
			"team":     {New: a.newTeam, Missing: attack.Params{"id": "999999"}, Read: "GET /teams/{id}", Owners: []string{"red", "blue"}},
			// These belong to one user, the manager, and not to the team: the other member must not get at them. They have no
			// Read, because the other member may read the page of the team.
			"managed team":    {New: a.newManagedTeam, Missing: attack.Params{"id": "999999", "name": "none"}},
			"managed member":  {New: a.newMember, Missing: attack.Params{"id": "999999"}},
			"sent invitation": {New: a.newSentInvitation, Missing: attack.Params{"id": "999999"}},
			"invitation":      {New: a.newInvitation, Missing: attack.Params{"id": "999999"}, Read: "GET /teams"},
			"token":           {New: a.newToken, Missing: attack.Params{"id": "999999"}, Read: "GET /account/tokens"},
			"user":            {New: a.newUser, Missing: attack.Params{"id": "999999"}, Read: "GET /admin/users", ReadAs: "root"},
			"mail":            {New: a.newMail, Missing: attack.Params{"id": "999999", "code": rand.Text()}},
			"shared":          {New: a.newShared, Missing: attack.Params{"id": "999999", "code": rand.Text()}},
		},
		Sessions: []attack.Session{
			{Actor: "anna", SignIn: "POST /login", Logout: "POST /logout", EndOthers: "POST /account/password", Disable: disable, Expire: a.expire,
				NewUser: func(name string) (attack.Actor, error) { a.addUser(name, "user"); return a.person(name, "user"), nil }},
			{Actor: "root", Logout: "POST /logout", Disable: disable, Expire: a.expire,
				NewUser:  func(name string) (attack.Actor, error) { a.addUser(name, "admin"); return a.person(name, "admin"), nil },
				TakeRole: func(name string) error { return a.asRoot(s.Handler, name, "role", url.Values{"role": {"user"}}) }},
			{Actor: "anna writes", Disable: disable, Expire: a.expire,
				NewUser: func(name string) (attack.Actor, error) {
					a.addUser(name, "user")
					return a.program(name, name, true), nil
				}},
		},
		// A link for a new password works once, also if somebody sends it several times at the same moment.
		Races: []attack.Race{{
			Route: "POST /password/{id}", Actors: []string{attack.Anonymous}, Most: 1,
			New: func() (attack.Params, attack.Body, error) {
				p, err := a.newMail("", rand.Text())
				return p, attack.Body{}, err
			},
			Count: func(p attack.Params) (int, error) { return a.passwordsSet(p["email"]) },
		}, {
			// A team has two managers, and both leave at the same moment. One of them must stay.
			Route: "POST /teams/{id}/leave", Actors: []string{"anna", "ben"}, Most: 1,
			New: func() (attack.Params, attack.Body, error) {
				p, err := a.teamWith("two managers", map[string]string{"anna": "manager", "ben": "manager"})
				return p, attack.Body{}, err
			},
			Count: func(p attack.Params) (n int, err error) {
				err = a.db.QueryRow("SELECT 2 - COUNT(*) FROM members WHERE team_id = ?", p["id"]).Scan(&n)
				return n, err
			},
		}},
		Log: a.lines.read,
	}
}

// Who can own a note or a notebook: each user and each team.
var everybody = []string{"anna", "ben", "root", "carol", "red", "blue"}

// teams has two users in each team, so that the attacks also try the other member. The first one is a manager.
var teams = map[string][2]string{"red": {"anna", "ben"}, "blue": {"root", "carol"}}

func in(team string, a attack.Actor) attack.Actor {
	a.Groups = []string{team}
	return a
}

// addTeams makes the teams red and blue. In each one is also mona, a manager who never signs in. So the other manager
// may leave.
func (a *testApp) addTeams() {
	a.t.Helper()
	a.addUser("carol", "user")
	a.addUser("mona", "user")
	for name := range teams {
		p, err := a.newTeam(name, name)
		if err != nil {
			a.t.Fatal(err)
		}
		a.ids[name] = p["id"]
	}
	// Somebody from the other team is invited, and has not accepted. Without this, no attack would notice if an invitation
	// alone already opened the notes.
	for team, who := range map[string]string{"red": "carol", "blue": "ben"} {
		if _, err := a.invitationTo(emailOf(who), a.ids[team]); err != nil {
			a.t.Fatal(err)
		}
	}
}

func (a *testApp) teamWith(name string, roles map[string]string) (attack.Params, error) {
	id, err := a.insert("INSERT INTO teams (name) VALUES (?)", name)
	for who, role := range roles {
		if err == nil {
			_, err = a.insert("INSERT INTO members (team_id, user_id, role) VALUES (?, ?, ?)", id, a.ids[who], role)
		}
	}
	return attack.Params{"id": id}, err
}

// newTeam makes another team with the same people as the team owner. If owner is a user, this is the manager, and the
// other one is a member.
func (a *testApp) newTeam(owner, marker string) (attack.Params, error) {
	for name, two := range teams {
		manager, other := two[0], two[1]
		if owner == other {
			manager, other = other, manager
		}
		if owner == name || owner == manager {
			return a.teamWith(marker, map[string]string{"mona": "manager", manager: "manager", other: "member"})
		}
	}
	return nil, errors.New("nobody is in a team with " + owner)
}

// newManagedTeam also returns the name, which the form to delete the team needs.
func (a *testApp) newManagedTeam(owner, marker string) (attack.Params, error) {
	p, err := a.newTeam(owner, marker)
	if err == nil {
		p["name"] = marker
	}
	return p, err
}

func (a *testApp) newMember(owner, marker string) (attack.Params, error) {
	t, err := a.newTeam(owner, marker)
	if err != nil {
		return nil, err
	}
	a.addUser(marker, "user")
	id, err := a.insert("INSERT INTO members (team_id, user_id, role) VALUES (?, ?, 'member')", t["id"], a.ids[marker])
	return attack.Params{"id": id}, err
}

func (a *testApp) newSentInvitation(owner, marker string) (attack.Params, error) {
	t, err := a.newTeam(owner, marker)
	if err != nil {
		return nil, err
	}
	return a.invitationTo(emailOf(marker), t["id"])
}

// newInvitation is for the owner, and nobody whom the attacks know is in the team.
func (a *testApp) newInvitation(owner, marker string) (attack.Params, error) {
	t, err := a.teamWith(marker, map[string]string{"mona": "manager"})
	if err != nil {
		return nil, err
	}
	return a.invitationTo(emailOf(owner), t["id"])
}

func (a *testApp) invitationTo(email, team string) (attack.Params, error) {
	id, err := a.insert("INSERT INTO invitations (team_id, email, expires_at) VALUES (?, ?, UTC_TIMESTAMP(6) + INTERVAL 1 HOUR)", team, email)
	return attack.Params{"id": id}, err
}

// ownerColumn is where the owner of a note or a notebook stands.
func ownerColumn(owner string) string {
	if _, is := teams[owner]; is {
		return "team_id"
	}
	return "owner_id"
}

func (a *testApp) newNote(owner, marker string) (attack.Params, error) {
	id, err := a.insert("INSERT INTO notes ("+ownerColumn(owner)+", title, text) VALUES (?, ?, '')", a.ids[owner], marker)
	return attack.Params{"id": id}, err
}

func (a *testApp) newNotebook(owner, marker string) (attack.Params, error) {
	id, err := a.insert("INSERT INTO notebooks ("+ownerColumn(owner)+", name) VALUES (?, ?)", a.ids[owner], marker)
	return attack.Params{"id": id}, err
}

func (a *testApp) newToken(owner, marker string) (attack.Params, error) {
	id, err := a.insert(`INSERT INTO tokens (owner_id, name, may_write, token_hash, expires_at)
		VALUES (?, ?, FALSE, ?, UTC_TIMESTAMP(6) + INTERVAL 1 HOUR)`, a.ids[owner], marker, hashOf(marker))
	return attack.Params{"id": id}, err
}

func (a *testApp) newUser(_, marker string) (attack.Params, error) {
	a.addUser(marker, "user")
	return attack.Params{"id": a.ids[marker]}, nil
}

func (a *testApp) newShared(owner, marker string) (attack.Params, error) {
	code := rand.Text()
	id, err := a.insert("INSERT INTO notes (owner_id, title, text, share_hash) VALUES (?, ?, '', ?)", a.ids[owner], marker, hashOf(code))
	return attack.Params{"id": id, "code": code}, err
}

// newMail makes a link as it would be in an e-mail. It belongs to nobody who is signed in. No route uses "email",
// it is for passwordsSet.
func (a *testApp) newMail(_, marker string) (attack.Params, error) {
	link, err := a.newLink(context.Background(), emailOf(marker))
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	return attack.Params{"id": strings.TrimPrefix(u.Path, "/password/"), "code": u.Query().Get("code"), "email": emailOf(marker)}, nil
}

// passwordsSet says how often somebody chose the password of an account with a link.
func (a *testApp) passwordsSet(email string) (n int, err error) {
	err = server.root.QueryRow("SELECT COUNT(*) FROM "+a.schema()+".audit_log l JOIN "+a.schema()+`.users u ON u.id = l.user_id
		WHERE l.action = 'password set with a link' AND u.email = ?`, email).Scan(&n)
	return n, err
}
