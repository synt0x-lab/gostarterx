package app

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// TestDefences takes one defence after another out, and expects that an attack succeeds then, on each route that
// the defence holds. So we know that TestSecurity notices if somebody removes one. When you add a route, add it
// here to the defences that it needs.
func TestDefences(t *testing.T) {
	t.Parallel()
	public := []string{"GET /{$}", "GET /login", "GET /register", "GET /forgot"}
	pages := []string{"GET /account", "GET /account/tokens", "GET /notebooks", "GET /notebooks/{id}", "GET /notes", "GET /notes/{id}", "GET /admin/users"}
	links := []string{"GET /password/{id}", "GET /shared/{id}"}
	// DELETE is not here: before a browser sends it from another site, it asks the application, and that has no CORS.
	actions := []string{
		"POST /logout", "POST /account", "POST /account/password", "POST /account/tokens", "POST /account/tokens/{id}/delete",
		"POST /notebooks", "POST /notebooks/{notebook}/notes/{note}", "POST /notes", "POST /notes/{id}", "POST /notes/{id}/delete",
		"POST /notes/{id}/share", "POST /notes/{id}/unshare", "POST /import", "POST /admin/users/{id}/role", "POST /admin/users/{id}/disable",
	}
	on := func(defence string, routes ...[]string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: slices.Concat(routes...), Runs: []string{defence}}
	}
	// guard and the query both look at the owner, so both must go.
	owner := func(query string, routes ...string) attack.Proof {
		return attack.Proof{Defence: "owner", Routes: routes, Runs: []string{"owner", query}}
	}
	query := func(defence, query string, routes ...string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: routes, Runs: []string{query}}
	}
	attack.ProveRoutes(t, without,
		on("headers", public, pages, links, []string{"GET /healthz", "GET /static/style.css", "GET /export"}),
		on("cache", public, pages, links, []string{"GET /export"}),
		on("host", public, pages, links, []string{"GET /static/style.css", "GET /export"}),
		on("csrf", actions),
		on("body", []string{"POST /login", "POST /register", "POST /forgot", "POST /password/{id}", "POST /account", "POST /account/password",
			"POST /account/tokens", "POST /notebooks", "POST /notes", "POST /notes/{id}", "POST /import", "POST /admin/users/{id}/role",
			"POST /admin/users/{id}/disable"}),

		attack.Proof{Defence: "visitor", Routes: []string{"GET /notes", "GET /notebooks", "GET /export"}},
		on("roles", []string{"POST /logout", "GET /account", "POST /account", "POST /account/password", "GET /account/tokens", "POST /account/tokens",
			"POST /notebooks", "POST /notes", "POST /import", "GET /admin/users", "POST /admin/users/{id}/role", "POST /admin/users/{id}/disable"}),

		owner("removeToken", "POST /account/tokens/{id}/delete"),
		owner("findNotebook", "GET /notebooks/{id}"),
		owner("putInNotebook", "POST /notebooks/{notebook}/notes/{note}"),
		owner("findNote", "GET /notes/{id}"),
		owner("updateNote", "POST /notes/{id}"),
		owner("removeNote", "POST /notes/{id}/delete", "DELETE /notes/{id}"),
		owner("setShare", "POST /notes/{id}/share", "POST /notes/{id}/unshare"),

		query("list", "notesOf", "GET /notes", "GET /export"),
		query("list", "notebooksOf", "GET /notebooks"),
		query("list", "tokensOf", "GET /account/tokens"),

		query("code", "findLink", "GET /password/{id}", "POST /password/{id}"),
		query("code", "findShared", "GET /shared/{id}"),

		attack.Proof{Unproven: "nothing is there yet, so the handler refuses everybody as well", Routes: []string{"GET /api/"}},
	)
}

// The time limits belong to the server and not to a route.
func TestTimeLimits(t *testing.T) {
	t.Parallel()
	attack.Prove(t, without, "time")
}

// ofOwner has the queries that look for one object of the user.
var ofOwner = map[string]string{
	"findNote": findNote, "updateNote": updateNote, "removeNote": removeNote, "setShare": setShare,
	"findNotebook": findNotebook, "notesIn": notesIn, "putInNotebook": putInNotebook, "removeToken": removeToken,
}

// loosen gives the application other queries, in which the conditions about the owner and the code are always true.
func (a *testApp) loosen(t *testing.T, trace *attack.Trace, queries map[string]string) {
	always := strings.NewReplacer("b.owner_id = n.owner_id", "TRUE", "n.owner_id = ?", "? IS NOT NULL", "owner_id = ?", "? IS NOT NULL",
		"l.code_hash = ?", "? IS NOT NULL", "code_hash = ?", "? IS NOT NULL", "n.share_hash = ?", "? IS NOT NULL")
	var list []attack.Query
	for name, q := range queries {
		list = append(list, attack.Query{Name: name, Old: q, New: always.Replace(q)})
	}
	a.db = attack.ReplaceQueries(t, a.db, trace, list...)
}

// without builds the application without the defence that off names. If off is empty, it is complete.
func without(t *testing.T, off string) attack.Spec {
	if off != "" {
		t.Parallel() // each has a database of its own
	}
	a, trace := newTestApp(t), &attack.Trace{}
	rules := maps.Clone(a.rules) // what should be, also if the application gets a wrong rule below
	switch off {
	case "owner":
		a.loosen(t, trace, ofOwner)
	case "list":
		a.loosen(t, trace, map[string]string{"notesOf": notesOf, "notebooksOf": notebooksOf, "tokensOf": tokensOf})
	case "code":
		a.loosen(t, trace, map[string]string{"findLink": findLink, "useLink": useLink, "findShared": findShared})
	case "visitor":
		for _, route := range []string{"GET /notes", "GET /notebooks", "GET /export"} {
			a.rules[route] = access.Public
		}
	}
	server := a.server()
	switch off {
	case "headers", "cache", "host", "csrf", "body", "roles", "owner":
		server.Handler = attack.Without(t, server.Handler, trace, off)
	case "time":
		server = &http.Server{Handler: server.Handler} //nolint:gosec // without time limits on purpose
	case "", "list", "code", "visitor":
	default:
		t.Fatalf("unknown defence %q", off)
	}
	s := a.spec(server)
	s.Rules, s.Trace = rules, trace
	return s
}

// guard and the queries both look at the owner. TestSecurity notices only if both are gone, so this test lets each of
// them work alone.
func TestEachOwnerCheckAlone(t *testing.T) {
	t.Parallel()
	for _, off := range []string{"the queries", "guard"} {
		a := newTestApp(t)
		if off == "the queries" {
			a.loosen(t, nil, ofOwner)
		}
		h := a.server().Handler
		if off == "guard" {
			h = attack.Without(t, h, nil, "owner")
		}
		object := func(create func(owner, marker string) (attack.Params, error), owner string) string {
			p, err := create(owner, "of "+owner)
			if err != nil {
				t.Fatal(err)
			}
			return p["id"]
		}
		note, book, token := object(a.newNote, "anna"), object(a.newNotebook, "anna"), object(a.newToken, "anna")
		bensNote, bensBook := object(a.newNote, "ben"), object(a.newNotebook, "ben")
		form := url.Values{"title": {"changed"}}
		ben, anna := a.as(h, "ben"), a.as(h, "anna")
		for _, foreign := range []struct {
			address string
			form    url.Values
		}{
			{"/notes/" + note, nil},
			{"/notes/" + note, form},
			{"/notes/" + note + "/share", form},
			{"/notes/" + note + "/unshare", form},
			{"/notebooks/" + book, nil},
			{"/notebooks/" + book + "/notes/" + note, form},
			{"/notebooks/" + book + "/notes/" + bensNote, form},
			{"/notebooks/" + bensBook + "/notes/" + note, form},
			{"/account/tokens/" + token + "/delete", form},
			{"/notes/" + note + "/delete", form},
		} {
			if w := ben.do(foreign.address, foreign.form); w.Code != http.StatusNotFound {
				t.Errorf("without %s, somebody else gets status %d from %s", off, w.Code, foreign.address)
			}
		}
		// The same objects are there for their owner.
		anna.want(303, "/notebooks/"+book+"/notes/"+note, form)
		anna.want(303, "/account/tokens/"+token+"/delete", form)
		anna.want(303, "/notes/"+note+"/delete", form)
	}
}
