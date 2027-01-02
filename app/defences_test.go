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
	pages := []string{"GET /account", "GET /account/tokens", "GET /notebooks", "GET /notebooks/{id}", "GET /notes", "GET /notes/{id}", "GET /teams", "GET /teams/{id}", "GET /admin/users"}
	links := []string{"GET /password/{id}", "GET /shared/{id}"}
	// DELETE is not here: before a browser sends it from another site, it asks the application, and that has no CORS.
	endLogin := []string{"POST /logout", "POST /account/password"} // these end the login with which somebody sends them
	actions := []string{
		"POST /account", "POST /account/tokens", "POST /account/tokens/{id}/delete",
		"POST /notebooks", "POST /notebooks/{notebook}/notes/{note}", "POST /notes", "POST /notes/{id}", "POST /notes/{id}/delete",
		"POST /notes/{id}/share", "POST /notes/{id}/unshare", "POST /import", "POST /admin/users/{id}/role", "POST /admin/users/{id}/disable",
		"POST /teams", "POST /teams/{id}/notes", "POST /teams/{id}/notebooks", "POST /teams/{id}/leave", "POST /teams/{id}/invitations",
		"POST /teams/{id}/delete", "POST /members/{id}/role", "POST /members/{id}/remove",
		"POST /invitations/{id}/accept", "POST /invitations/{id}/decline", "POST /invitations/{id}/withdraw",
	}
	on := func(defence string, routes ...[]string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: slices.Concat(routes...), Runs: []string{defence}}
	}
	// guard and the queries both look at the owner, so all must go. part splits a slow build, so that the parts run at the
	// same time.
	owner := func(part, queries string, routes ...string) attack.Proof {
		return attack.Proof{Defence: "owner of " + part, Routes: routes, Runs: append(strings.Fields(queries), "owner")}
	}
	roles := func(part string, routes ...string) attack.Proof {
		return attack.Proof{Defence: "roles for " + part, Routes: routes, Runs: []string{"roles"}}
	}
	query := func(defence, query string, routes ...string) attack.Proof {
		return attack.Proof{Defence: defence, Routes: routes, Runs: []string{query}}
	}
	attack.ProveRoutes(t, without,
		on("headers", public, pages, links, []string{"GET /healthz", "GET /static/style.css", "GET /export"}),
		on("cache", public, pages, links, []string{"GET /export"}),
		on("host", public, pages, links, []string{"GET /static/style.css", "GET /export"}),
		on("csrf", endLogin, actions),
		on("body", []string{"POST /login", "POST /register", "POST /forgot", "POST /password/{id}", "POST /account", "POST /account/password",
			"POST /account/tokens", "POST /notebooks", "POST /notes", "POST /notes/{id}", "POST /import", "POST /admin/users/{id}/role",
			"POST /admin/users/{id}/disable", "POST /teams", "POST /teams/{id}/notes", "POST /teams/{id}/notebooks",
			"POST /teams/{id}/invitations", "POST /teams/{id}/delete", "POST /members/{id}/role"}),

		attack.Proof{Defence: "visitor", Routes: []string{"GET /notes", "GET /notebooks", "GET /export"}},
		roles("the account", "POST /logout", "GET /account", "POST /account", "POST /account/password", "GET /account/tokens", "POST /account/tokens"),
		roles("notes and teams", "POST /notebooks", "POST /notes", "POST /import", "GET /teams", "POST /teams"),
		roles("the list of accounts", "GET /admin/users"),
		roles("the role of an account", "POST /admin/users/{id}/role"),
		roles("disabling an account", "POST /admin/users/{id}/disable"),

		owner("notes", "findNote", "GET /notes/{id}"),
		owner("notes", "updateNote", "POST /notes/{id}"),
		owner("notes", "removeNote", "POST /notes/{id}/delete", "DELETE /notes/{id}"),
		owner("links and tokens", "setShare", "POST /notes/{id}/share", "POST /notes/{id}/unshare"),
		owner("links and tokens", "removeToken", "POST /account/tokens/{id}/delete"),
		owner("notebooks", "findNotebook", "GET /notebooks/{id}"),
		owner("notebooks and notes", "putInNotebook", "POST /notebooks/{notebook}/notes/{note}"),
		owner("teams", "findTeam", "GET /teams/{id}"),
		owner("teams", "addToTeam", "POST /teams/{id}/notes"),
		owner("teams", "findTeam addTeamBook", "POST /teams/{id}/notebooks"),
		owner("teams", "leaveTeam", "POST /teams/{id}/leave"),
		owner("managed teams", "replaceInvitation addInvitation", "POST /teams/{id}/invitations"),
		owner("managed teams", "findTeam removeTeam", "POST /teams/{id}/delete"),
		owner("members", "findMember setMember", "POST /members/{id}/role"),
		owner("members", "findMember removeMember", "POST /members/{id}/remove"),
		owner("invitations", "findInvitation join useInvitation", "POST /invitations/{id}/accept"),
		owner("invitations", "findInvitation useInvitation", "POST /invitations/{id}/decline"),
		owner("invitations", "findSent withdraw", "POST /invitations/{id}/withdraw"),

		query("list", "notesOf", "GET /notes"),
		query("list", "teamsOf", "GET /teams"),
		// The other half of each list: the notes and the notebooks of teams.
		query("list for teams", "notesOf", "GET /notes"),
		query("list for teams", "notebooksOf", "GET /notebooks"),
		query("list", "ownNotes", "GET /export"),
		query("list", "notebooksOf", "GET /notebooks"),
		query("list", "tokensOf", "GET /account/tokens"),

		// An attack tries all routes with one old login. Without the defence, a route in endLogin would end it, and the routes
		// after that would refuse it for this reason. So each of them has a build of its own.
		query("time of sessions for pages", "findSession", slices.Concat(pages, []string{"GET /export"})...),
		query("time of sessions for actions", "findSession", slices.Concat(actions, []string{"DELETE /notes/{id}"})...),
		query("time of sessions at the logout", "findSession", "POST /logout"),
		query("time of sessions for a new password", "findSession", "POST /account/password"),
		query("time of tokens", "findToken", "GET /notebooks", "POST /notebooks", "GET /notebooks/{id}", "POST /notebooks/{notebook}/notes/{note}",
			"GET /notes", "POST /notes", "GET /notes/{id}", "POST /notes/{id}", "POST /notes/{id}/delete", "DELETE /notes/{id}", "GET /export", "POST /import"),

		query("code", "findLink", "GET /password/{id}", "POST /password/{id}"),
		query("once", "useLink", "POST /password/{id}"),
		query("code", "findShared", "GET /shared/{id}"),

		attack.Proof{Unproven: "nothing is there yet, so the handler refuses everybody as well", Routes: []string{"GET /api/"}},
	)
}

// The time limits belong to the server and not to a route, and so does what the log must not have.
func TestTimeLimits(t *testing.T) {
	t.Parallel()
	attack.Prove(t, without, "time", "log")
}

// ofOwner has the queries that look for one object of the user.
var ofOwner = map[string]string{
	"findNote": findNote, "updateNote": updateNote, "removeNote": removeNote, "setShare": setShare,
	"findNotebook": findNotebook, "notesIn": notesIn, "putInNotebook": putInNotebook, "removeToken": removeToken,
	"findTeam": findTeam, "addToTeam": addToTeam, "addTeamBook": addTeamBook, "leaveTeam": leaveTeam, "removeTeam": removeTeam,
	"replaceInvitation": replaceInvitation, "addInvitation": addInvitation, "findMember": findMember, "setMember": setMember, "removeMember": removeMember,
	"findInvitation": findInvitation, "join": join, "useInvitation": useInvitation, "findSent": findSent, "withdraw": withdraw,
}

// loosen gives the application other queries, in which the conditions about the owner, the code and the time of a login
// are always true.
func (a *testApp) loosen(t *testing.T, trace *attack.Trace, queries map[string]string) {
	always := strings.NewReplacer(mine, "(? IS NOT NULL OR ? IS NOT NULL)", sameOwner, "TRUE", ofUser, "? IS NOT NULL",
		asManager, "? IS NOT NULL", "m.user_id = ?", "? IS NOT NULL", "AND user_id = ?", "AND ? IS NOT NULL", "u.id = ?", "? IS NOT NULL",
		"owner_id = ?", "? IS NOT NULL", "l.code_hash = ?", "? IS NOT NULL", "code_hash = ?", "? IS NOT NULL", "AND o.share_hash = ?", "AND ? IS NOT NULL",
		"s.expires_at > UTC_TIMESTAMP(6)", "TRUE", "t.expires_at > UTC_TIMESTAMP(6)", "TRUE")
	var list []attack.Query
	for name, q := range queries {
		q := attack.Query{Name: name, Old: q, New: always.Replace(q)}
		if name == "addToTeam" || name == "addInvitation" || name == "leaveTeam" {
			q.New += " LIMIT 1" // a team has several members, and without the user, all of them fit
		}
		list = append(list, q)
	}
	a.db = attack.ReplaceQueries(t, a.db, trace, list...)
}

// looseHalf takes one half of the condition out of the lists of notes and notebooks. The other half stays.
func (a *testApp) looseHalf(t *testing.T, trace *attack.Trace, half string) {
	always := strings.Replace(half, "= ?", "IS NOT NULL AND ? IS NOT NULL", 1)
	a.db = attack.ReplaceQueries(t, a.db, trace,
		attack.Query{Name: "notesOf", Old: notesOf, New: strings.Replace(notesOf, half, always, 1)},
		attack.Query{Name: "notebooksOf", Old: notebooksOf, New: strings.Replace(notebooksOf, half, always, 1)})
}

// without builds the application without the defence that off names. If off is empty, it is complete.
func without(t *testing.T, off string) attack.Spec {
	if off != "" {
		t.Parallel() // each has a database of its own
	}
	a, trace := newTestApp(t), &attack.Trace{}
	rules := maps.Clone(a.rules) // what should be, also if the application gets a wrong rule below
	defence := off
	if strings.HasPrefix(off, "owner of ") || strings.HasPrefix(off, "roles for ") {
		defence = off[:len("owner")] // a part of a slow build
	}
	switch off {
	case "list":
		a.loosen(t, trace, map[string]string{"ownNotes": ownNotes, "tokensOf": tokensOf, "teamsOf": teamsOf})
		a.looseHalf(t, trace, ofUser)
	case "list for teams":
		a.looseHalf(t, trace, ofTeams)
	case "code":
		a.loosen(t, trace, map[string]string{"findLink": findLink, "useLink": useLink, "findShared": findShared})
	case "time of sessions for pages", "time of sessions for actions", "time of sessions at the logout", "time of sessions for a new password":
		a.loosen(t, trace, map[string]string{"findSession": findSession})
	case "time of tokens":
		a.loosen(t, trace, map[string]string{"findToken": findToken})
	case "once":
		// It always adds one row, so every request believes that it was the one that used the link up.
		a.db = attack.ReplaceQueries(t, a.db, trace, attack.Query{Name: "useLink", Old: useLink,
			New: "INSERT INTO audit_log (at, ip, action, about) SELECT UTC_TIMESTAMP(6), '', '', '' FROM DUAL WHERE ? IS NOT NULL AND ? IS NOT NULL"})
	case "visitor":
		for _, route := range []string{"GET /notes", "GET /notebooks", "GET /export"} {
			a.rules[route] = access.Public
		}
	}
	if defence == "owner" {
		a.loosen(t, trace, ofOwner)
	}
	server := a.server()
	switch defence {
	case "headers", "cache", "host", "csrf", "body", "roles", "owner":
		server.Handler = attack.Without(t, server.Handler, trace, defence)
	case "time":
		server = &http.Server{Handler: server.Handler} //nolint:gosec // without time limits on purpose
	case "log":
		next := server.Handler
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a.Log.Info("a request", "address", r.URL.String()) // it has the code of a link
			next.ServeHTTP(w, r)
		})
	case "", "list", "list for teams", "code", "visitor", "once", "time of tokens",
		"time of sessions for pages", "time of sessions for actions", "time of sessions at the logout", "time of sessions for a new password":
	default:
		t.Fatalf("unknown defence %q", off)
	}
	s := a.spec(server)
	s.Rules, s.Trace = rules, trace
	// These attacks are slow, and say something only about the defences in their names. So the other builds leave them
	// out. The complete application gets all attacks.
	if off != "" && !strings.HasPrefix(off, "time of ") {
		s.Sessions = nil
	}
	if off != "" && off != "once" {
		s.Races = nil
	}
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
		// In a team with anna as its manager and ben as a member. root is not in it.
		red := a.team("red", map[string]string{"anna": "manager", "ben": "member"})
		a.ids["red"] = strings.TrimPrefix(red, "/teams/")
		note2, book2 := object(a.newNote, "red"), object(a.newNotebook, "red")
		invitation := func(email string) string {
			p, err := a.invitationTo(email, a.ids["red"])
			if err != nil {
				t.Fatal(err)
			}
			return "/invitations/" + p["id"]
		}
		forBen, forNobody := invitation(emailOf("ben")), invitation("nobody@example.test")
		form := url.Values{"title": {"changed"}, "name": {"red"}, "role": {"member"}, "email": {"new@example.test"}}
		ben, anna, root := a.as(h, "ben"), a.as(h, "anna"), a.as(h, "root")
		type request struct {
			address string
			form    url.Values
		}
		ofManager := []request{
			{red + "/invitations", form},
			{a.member("anna") + "/role", form},
			{a.member("anna") + "/remove", form},
			{forNobody + "/accept", form},
			{forNobody + "/decline", form},
			{forNobody + "/withdraw", form},
			{red + "/delete", form},
		}
		refused := func(name string, who *browser, requests ...request) {
			for _, foreign := range requests {
				if w := who.do(foreign.address, foreign.form); w.Code != http.StatusNotFound {
					t.Errorf("without %s, %s gets status %d from %s", off, name, w.Code, foreign.address)
				}
			}
		}
		refused("the other user", ben,
			request{"/notes/" + note, nil},
			request{"/notes/" + note, form},
			request{"/notes/" + note + "/share", form},
			request{"/notes/" + note + "/unshare", form},
			request{"/notebooks/" + book, nil},
			request{"/notebooks/" + book + "/notes/" + note, form},
			request{"/notebooks/" + book + "/notes/" + bensNote, form},
			request{"/notebooks/" + bensBook + "/notes/" + note, form},
			request{"/account/tokens/" + token + "/delete", form},
			request{"/notes/" + note + "/delete", form},
		)
		refused("a member", ben, ofManager...)
		refused("somebody outside", root, ofManager...)
		refused("somebody outside", root,
			request{red, nil},
			request{red + "/notes", form},
			request{red + "/notebooks", form},
			request{red + "/leave", form},
			request{"/notes/" + note2, nil},
			request{"/notes/" + note2, form},
			request{"/notebooks/" + book2, nil},
			request{"/notebooks/" + book2 + "/notes/" + note2, form},
			request{forBen + "/accept", form},
			request{forBen + "/decline", form},
			request{"/notes/" + note2 + "/delete", form},
		)
		// The same objects are there for their owner.
		anna.want(303, "/notebooks/"+book+"/notes/"+note, form)
		anna.want(303, "/account/tokens/"+token+"/delete", form)
		anna.want(303, "/notes/"+note+"/delete", form)
		ben.want(303, "/notebooks/"+book2+"/notes/"+note2, form)
		ben.want(303, forBen+"/decline", form)
		anna.want(303, forNobody+"/withdraw", form)
		anna.want(303, red+"/delete", form)
	}
}
