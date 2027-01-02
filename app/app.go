// Package app is the whole application: notes that belong to somebody.
//
// Begin with the function routes. It lists every page and who may use it.
package app

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/guard"
	"github.com/synt0x-lab/gohardenx/route"
)

const (
	// maxText is the longest text of a note in bytes. The column holds 65,535.
	maxText = 60_000
	// maxForm is the largest form in bytes. A browser sends each byte of a letter such as "é" as three, "%C3".
	// So the longest text needs three times its size, and there is some room for the other fields.
	maxForm = 3*maxText + 8<<10
)

// Config is what differs from one installation to the next.
type Config struct {
	PublicURL *url.URL       // the address in the browser, such as https://notes.example.com
	Proxies   []netip.Prefix // the proxies in front of the application, see clientIP
	HSTS      time.Duration  // how long browsers must use HTTPS; 0 leaves it out
	Send      func(to, subject, text string) error
	Log       *slog.Logger // where the application writes what went wrong; slog.Default() if it is nil
}

// App is the application.
type App struct {
	Config
	db        *sql.DB
	endpoints []endpoint
	rules     access.Rules
	limits    limits
	tries     counter
	hash      hashCost
	proxyHint sync.Once
	queue     queue
}

// An endpoint is a page or an action, and who may use it.
type endpoint struct {
	pattern string // as for http.ServeMux
	rule    access.Rule
	handler handler
}

// routes is the list of everything that a browser can ask for. Read it line by line: the application
// does exactly what the rules say, also if one is wrong.
func (a *App) routes() []endpoint {
	// An API token has a role of its own. So a page is closed for tokens, unless its rule names them.
	person := []string{"user", "admin"}
	writer := []string{"user", "admin", "write token"}
	reader := []string{"user", "admin", "write token", "read token"}
	owner := func(kind string, roles []string) access.Rule { return access.Owner(kind).WithRole(roles...) }

	return []endpoint{
		{"GET /{$}", access.Public, a.home},
		{"GET /healthz", access.Public, a.healthy},
		{"GET /static/style.css", access.Public, a.style},

		{"GET /login", access.Public, a.showLogin},
		{"POST /login", access.Public, a.login},
		{"POST /logout", access.Roles(person...), a.logout},
		{"GET /register", access.Public, a.showRegister},
		{"POST /register", access.Public, a.register},
		{"GET /forgot", access.Public, a.showForgot},
		{"POST /forgot", access.Public, a.forgot},
		{"GET /password/{id}", access.Link("mail", "code"), a.showPassword},
		{"POST /password/{id}", access.Link("mail", "code"), a.setPassword},

		{"GET /account", access.Roles(person...), a.showAccount},
		{"POST /account", access.Roles(person...), a.editAccount},
		{"POST /account/password", access.Roles(person...), a.changePassword},
		{"GET /account/tokens", owner("token", person), a.listTokens},
		{"POST /account/tokens", access.Roles(person...), a.addToken},
		{"POST /account/tokens/{id}/delete", owner("token", person), a.deleteToken},

		{"GET /notebooks", access.Roles(reader...), a.listNotebooks},
		{"POST /notebooks", access.Roles(writer...), a.addNotebook},
		{"GET /notebooks/{id}", owner("notebook", reader), a.showNotebook},
		{"POST /notebooks/{notebook}/notes/{note}", owner("notebook", writer).
			Param("notebook", "notebook", "id").Param("note", "note", "id"), a.moveNote},

		{"GET /notes", access.Roles(reader...), a.listNotes},
		{"POST /notes", access.Roles(writer...), a.addNote},
		{"GET /notes/{id}", owner("note", reader), a.showNote},
		{"POST /notes/{id}", owner("note", writer), a.editNote},
		{"POST /notes/{id}/delete", owner("note", writer), a.deleteNote},
		{"DELETE /notes/{id}", owner("note", writer), a.deleteNote}, // for programs: a form cannot send it
		{"POST /notes/{id}/share", owner("note", person), a.shareNote},
		{"POST /notes/{id}/unshare", owner("note", person), a.unshareNote},
		{"GET /shared/{id}", access.Link("shared", "code"), a.showShared},

		{"GET /teams", access.Roles(person...), a.listTeams},
		{"POST /teams", access.Roles(person...), a.addTeam},
		{"GET /teams/{id}", owner("team", person), a.showTeam},
		{"POST /teams/{id}/notes", owner("team", person), a.addTeamNote},
		{"POST /teams/{id}/notebooks", owner("team", person), a.addTeamNotebook},
		{"POST /teams/{id}/leave", owner("team", person), a.leave},
		// "managed" means that the user is a manager of this team, and not only a member.
		{"POST /teams/{id}/invitations", owner("managed team", person), a.invite},
		{"POST /teams/{id}/delete", owner("managed team", person), a.deleteTeam},
		{"POST /members/{id}/role", owner("managed member", person), a.setMemberRole},
		{"POST /members/{id}/remove", owner("managed member", person), a.dropMember},
		{"POST /invitations/{id}/accept", owner("invitation", person), a.acceptInvitation},
		{"POST /invitations/{id}/decline", owner("invitation", person), a.declineInvitation},
		{"POST /invitations/{id}/withdraw", owner("sent invitation", person), a.withdrawInvitation},

		{"GET /export", access.Roles(reader...), a.export},
		{"POST /import", access.Roles(writer...), a.importNotes},

		{"GET /admin/users", access.Roles("admin"), a.listUsers},
		{"POST /admin/users/{id}/role", access.Roles("admin").On("user"), a.setRole},
		{"POST /admin/users/{id}/disable", access.Roles("admin").On("user"), a.disableUser},

		// Nothing is here yet. The rule keeps it closed until somebody decides who may use it.
		{"/api/", access.Nobody, a.nothing},
	}
}

// New returns the application. db is the account that may not change tables. Call Close at the end.
func New(db *sql.DB, c Config) *App {
	if c.Log == nil {
		c.Log = slog.Default()
	}
	a := &App{Config: c, db: db, rules: access.Rules{}, limits: usualLimits, hash: usualCost,
		queue: queue{jobs: make(chan func(context.Context) error, 100), finished: make(chan struct{})}}
	a.endpoints = a.routes()
	for _, e := range a.endpoints {
		a.rules[e.ruleName()] = e.rule
	}
	go a.queue.work(a.Log)
	return a
}

// ruleName is the pattern with a method. A pattern without one serves every method, and its rule is
// about GET. All others are refused.
func (e endpoint) ruleName() string {
	if strings.HasPrefix(e.pattern, "/") {
		return "GET " + e.pattern
	}
	return e.pattern
}

// Server returns the server that the program starts and that the tests attack. Call it once. It is an
// error if a route has no rule.
func (a *App) Server(addr string) (*http.Server, error) {
	var mux route.Mux
	for _, e := range a.endpoints {
		mux.Handle(e.pattern, a.handle(e.handler))
	}
	h, err := guard.WithRules(&mux, guard.Config{
		Basics: guard.Basics{
			Hosts:     []string{a.PublicURL.Hostname()},
			HSTS:      a.HSTS,
			MaxBody:   maxForm,
			MaxBodyOn: map[string]int64{"POST /import": maxImport},
			Refuse:    a.refuse,
			Off: []guard.Off{
				{Defence: "host", Route: "GET /healthz", Reason: "a health check asks by IP address"},
				{Defence: "owner", Route: "GET /account/tokens", Reason: "a list has no ID; the query tokensOf has the owner"},
				{Defence: "link", Route: "GET /password/{id}", Reason: "the query findLink checks the code"},
				{Defence: "link", Route: "POST /password/{id}", Reason: "the query findLink checks the code"},
				{Defence: "link", Route: "GET /shared/{id}", Reason: "the query findShared checks the code"},
			},
		},
		Rules:   a.rules,
		Roles:   []string{"user", "admin"},
		Limited: []string{"read token", "write token"},
		User:    a.whoSent,
		Owns: guard.Owns{
			"note":     a.owns("SELECT COUNT(*) FROM notes o WHERE o.id = ? AND " + mine),
			"notebook": a.owns("SELECT COUNT(*) FROM notebooks o WHERE o.id = ? AND " + mine),
			"token":    a.owns("SELECT COUNT(*) FROM tokens WHERE id = ? AND owner_id = ?"),

			"team":            a.owns("SELECT COUNT(*) FROM members m WHERE m.team_id = ? AND m.user_id = ?"),
			"managed team":    a.owns("SELECT COUNT(*) FROM members m WHERE m.team_id = ? AND " + asManager),
			"managed member":  a.owns("SELECT COUNT(*) FROM members o" + managed),
			"invitation":      a.owns("SELECT COUNT(*) " + invited),
			"sent invitation": a.owns("SELECT COUNT(*) FROM invitations o" + managed),
		},
	})
	if err != nil {
		return nil, err
	}
	s := guard.Server(addr, h)
	s.ErrorLog = slog.NewLogLogger(a.Log.Handler(), slog.LevelError)
	return s, nil
}
