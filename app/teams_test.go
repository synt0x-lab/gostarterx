package app

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// What the attacks do not try with teams: who gets which role, when somebody is out, and what an invitation tells.

// team makes a team and returns its address.
func (a *testApp) team(name string, roles map[string]string) string {
	a.t.Helper()
	p, err := a.teamWith(name, roles)
	if err != nil {
		a.t.Fatal(err)
	}
	return "/teams/" + p["id"]
}

// invite invites somebody, and returns the address of the invitation.
func (b *browser) invite(team, name string) string {
	b.t.Helper()
	b.want(303, team+"/invitations", url.Values{"email": {emailOf(name)}})
	return fmt.Sprint("/invitations/", b.count("SELECT id FROM invitations WHERE email = ? ORDER BY id DESC LIMIT 1", emailOf(name)))
}

// member returns the address of somebody in the only team.
func (a *testApp) member(name string) string {
	a.t.Helper()
	return fmt.Sprint("/members/", a.count("SELECT id FROM members WHERE user_id = ?", a.ids[name]))
}

func (a *testApp) wantRole(name, role string) {
	a.t.Helper()
	if n := a.count("SELECT COUNT(*) FROM members WHERE user_id = ? AND role = ?", a.ids[name], role); n != 1 {
		a.t.Errorf("%s is not in the team with the role %s", name, role)
	}
}

func TestInvitation(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.addUser("carol", "user")
	h := a.server().Handler
	anna, ben, carol := a.as(h, "anna"), a.as(h, "ben"), a.as(h, "carol")
	red := find(t, `/teams/\d+`, anna.want(303, "/teams", url.Values{"name": {"The red team"}}))
	a.wantRole("anna", "manager")
	anna.want(422, red+"/invitations", url.Values{"email": {"no address"}})
	anna.want(303, red+"/invitations", url.Values{"email": {"Ben@Example.test"}}) // another spelling of the same address

	// Before ben accepts, he sees the name of the team and nothing else, and the team does not see his name.
	page := ben.want(200, "/teams", nil)
	until := time.Now().UTC().Add(invitationLife).Format(time.DateOnly)
	if !strings.Contains(page, "The red team, until "+until) || strings.Contains(page, `href="/teams/`) {
		t.Errorf("ben does not see just the invitation: %s", page)
	}
	ben.want(404, red, nil)
	if page := anna.want(200, red, nil); !strings.Contains(page, emailOf("ben")+", until "+until) || strings.Contains(page, "<td>ben</td>") {
		t.Errorf("the page of the team does not show just the address: %s", page)
	}
	if page := carol.want(200, "/teams", nil); strings.Contains(page, "The red team") {
		t.Error("somebody else sees the invitation")
	}

	invitation := find(t, `/invitations/\d+`, page)
	for _, who := range []*browser{carol, anna} {
		who.want(404, invitation+"/accept", url.Values{})
		who.want(404, invitation+"/decline", url.Values{})
	}
	ben.want(404, invitation+"/withdraw", url.Values{})
	ben.want(303, invitation+"/accept", url.Values{"role": {"manager"}}) // the field has no effect
	a.wantRole("ben", "member")
	ben.want(404, invitation+"/accept", url.Values{}) // it is used up

	// A member sees everybody, but neither who is invited, nor what only a manager can do.
	anna.invite(red, "carol")
	page = ben.want(200, red, nil)
	if !strings.Contains(page, emailOf("anna")) || strings.Contains(page, emailOf("carol")) || strings.Contains(page, `action="/members/`) ||
		strings.Contains(page, `action="`+red+`/delete"`) {
		t.Errorf("a member does not see the right things: %s", page)
	}
}

func TestInvitationThatIsOver(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, ben := a.as(h, "anna"), a.as(h, "ben")
	red := a.team("red", map[string]string{"anna": "manager"})
	refused := func(what, invitation string) {
		t.Helper()
		if w := ben.do(invitation+"/accept", url.Values{}); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", what, w.Code)
		}
	}

	withdrawn := anna.invite(red, "ben")
	anna.want(303, withdrawn+"/withdraw", url.Values{})
	refused("withdrawn", withdrawn)
	declined := anna.invite(red, "ben")
	ben.want(303, declined+"/decline", url.Values{})
	refused("declined", declined)
	older, newer := anna.invite(red, "ben"), anna.invite(red, "ben")
	refused("there is a newer one", older)
	if n := a.count("SELECT COUNT(*) FROM invitations"); n != 1 {
		t.Errorf("%d invitations, want one for each address", n)
	}

	if _, err := server.root.Exec("UPDATE " + a.schema() + ".invitations SET expires_at = UTC_TIMESTAMP(6)"); err != nil {
		t.Fatal(err)
	}
	refused("too old", newer)
	ben.want(404, newer+"/decline", url.Values{})
	for who, address := range map[*browser]string{anna: red, ben: "/teams"} {
		if page := who.want(200, address, nil); strings.Contains(page, `action="/invitations/`) {
			t.Errorf("an old invitation is on %s", address)
		}
	}
	if n := a.count("SELECT COUNT(*) FROM members"); n != 1 {
		t.Errorf("%d members, want only anna", n)
	}
	wantStatus(t, "login", send(h, "192.0.2.1", "/login", credentials(emailOf("anna"), testPassword)), 303)
	if n := a.count("SELECT COUNT(*) FROM invitations"); n != 0 {
		t.Error("nothing removes old invitations")
	}
}

// Neither the page nor the e-mail may tell more than the address that the manager wrote.
func TestInvitationTellsNothing(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna")
	red := a.team("Buy at evil.test", map[string]string{"anna": "manager"})
	var answers []string
	for _, name := range []string{"ben", "nobody"} {
		w := anna.do(red+"/invitations", url.Values{"email": {emailOf(name)}})
		page := strings.ReplaceAll(anna.want(200, red, nil), name, "somebody")
		answers = append(answers, fmt.Sprint(w.Code, w.Header(), w.Body, page))
		anna.want(303, fmt.Sprint("/invitations/", a.count("SELECT id FROM invitations"), "/withdraw"), url.Values{})
	}
	number := strings.NewReplacer("/invitations/1/", "", "/invitations/2/", "")
	if one, other := number.Replace(answers[0]), number.Replace(answers[1]); one != other {
		t.Errorf("the answer tells whether there is an account:\n%s\n%s", one, other)
	}

	mails := a.settled()
	if len(mails) != 2 {
		t.Fatalf("%d e-mails, want 2", len(mails))
	}
	for i, name := range []string{"ben", "nobody"} {
		m := mails[i]
		if m.to != emailOf(name) || !strings.Contains(m.text, "https://"+testHost+"/teams") {
			t.Errorf("a wrong e-mail: %v", m)
		}
		for _, secret := range []string{"evil.test", "anna"} { // otherwise everybody could send a text of their own through us
			if strings.Contains(m.subject+m.text, secret) {
				t.Errorf("the e-mail has %q: %v", secret, m)
			}
		}
	}
	if mails[0].text != mails[1].text || mails[0].subject != mails[1].subject {
		t.Errorf("the e-mail tells whether there is an account: %v", mails)
	}
}

func TestInvitationLimits(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.limits.mailsPerAddress = 2
	anna := a.as(a.server().Handler, "anna")
	red := a.team("red", map[string]string{"anna": "manager"})
	for _, want := range []int{303, 303, 429} {
		anna.want(want, red+"/invitations", url.Values{"email": {emailOf("ben")}})
	}
}

// Whoever is out has no access any more, from the next request on, and neither do the tokens.
func TestOutOfTheTeam(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"removed", "left"} {
		a := newTestApp(t)
		h := a.server().Handler
		anna, ben := a.as(h, "anna"), a.as(h, "ben")
		red := a.team("red", map[string]string{"anna": "manager", "ben": "member"})
		secret, err := a.token("ben", true)
		if err != nil {
			t.Fatal(err)
		}
		script := &browser{testApp: a, h: h, token: secret}
		note := find(t, `/notes/\d+`, ben.want(303, red+"/notes", url.Values{"title": {"Of the team"}}))
		ben.want(303, red+"/notebooks", url.Values{"name": {"Book of the team"}})
		book := find(t, `/notebooks/\d+`, ben.want(200, red, nil))
		for _, who := range []*browser{ben, script} {
			who.want(200, note, nil)
			who.want(200, book, nil)
		}

		if how == "removed" {
			anna.want(303, a.member("ben")+"/remove", url.Values{})
		} else {
			ben.want(303, red+"/leave", url.Values{})
		}
		for _, who := range []*browser{ben, script} {
			who.want(404, note, nil)
			who.want(404, note, url.Values{"title": {"changed"}})
			who.want(404, note+"/delete", url.Values{})
			who.want(404, book, nil)
			if page := who.want(200, "/notes", nil) + who.want(200, "/notebooks", nil); strings.Contains(page, "of the team") || strings.Contains(page, "Of the team") {
				t.Errorf("%s: the lists still have what belongs to the team: %s", how, page)
			}
		}
		ben.want(404, red, nil)
		anna.want(200, note, nil) // it belongs to the team, and not to ben
	}
}

func TestRolesInTheTeam(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	anna, ben := a.as(h, "anna"), a.as(h, "ben")
	red := a.team("red", map[string]string{"anna": "manager", "ben": "member"})
	member, manager := url.Values{"role": {"member"}}, url.Values{"role": {"manager"}}

	lastManager := func() {
		t.Helper()
		anna.want(422, red+"/leave", url.Values{})
		anna.want(422, a.member("anna")+"/role", member)
		anna.want(422, a.member("anna")+"/remove", url.Values{})
		a.wantRole("anna", "manager")
	}
	lastManager()
	ben.want(404, a.member("anna")+"/role", member)
	anna.want(422, a.member("ben")+"/role", url.Values{"role": {"owner"}})
	anna.want(303, a.member("ben")+"/role", manager)
	a.wantRole("ben", "manager")

	// A second invitation does not take the role away.
	ben.want(303, anna.invite(red, "ben")+"/accept", url.Values{})
	a.wantRole("ben", "manager")

	// A manager whose account is disabled does not count.
	if err := a.asRoot(h, "ben", "disable", url.Values{"disabled": {"yes"}}); err != nil {
		t.Fatal(err)
	}
	lastManager()
	if err := a.asRoot(h, "ben", "disable", url.Values{"disabled": {"no"}}); err != nil {
		t.Fatal(err)
	}

	// Now anna may step down. Then she is a member, and ben is the last manager.
	anna.want(303, a.member("anna")+"/role", member)
	anna.want(200, red, nil)
	anna.want(404, red+"/invitations", url.Values{"email": {emailOf("root")}})
	a.as(h, "ben").want(422, red+"/leave", url.Values{})
	anna.want(303, red+"/leave", url.Values{})
}

// If the administrator disables the only manager, the others are not locked in.
func TestTeamWithoutManager(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	red := a.team("red", map[string]string{"anna": "manager", "ben": "member"})
	if err := a.asRoot(h, "anna", "disable", url.Values{"disabled": {"yes"}}); err != nil {
		t.Fatal(err)
	}
	ben := a.as(h, "ben")
	ben.want(200, red, nil)
	ben.want(303, red+"/leave", url.Values{})
	a.as(h, "root").want(404, red, nil) // the administrator of the accounts is not in the team
}

func TestDeleteTeam(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna")
	red := a.team("Red", map[string]string{"anna": "manager", "ben": "member"})
	blue := a.team("Blue", map[string]string{"anna": "manager"})
	for _, address := range []string{red, blue} {
		note := find(t, `/notes/\d+`, anna.want(303, address+"/notes", url.Values{"title": {"A note"}}))
		anna.want(303, address+"/notebooks", url.Values{"name": {"A notebook"}})
		anna.want(303, find(t, `/notebooks/\d+`, anna.want(200, address, nil))+note, url.Values{})
	}
	anna.want(303, "/notes", url.Values{"title": {"Anna's own"}})
	anna.invite(red, "root")

	for _, name := range []string{"", "red", "Blue"} {
		anna.want(422, red+"/delete", url.Values{"name": {name}})
	}
	anna.want(200, red, nil)
	anna.want(303, red+"/delete", url.Values{"name": {"Red"}})
	anna.want(404, red, nil)
	for table, want := range map[string]int{"teams": 1, "members": 1, "invitations": 0, "notes": 2, "notebooks": 1} {
		if n := a.count("SELECT COUNT(*) FROM " + table); n != want {
			t.Errorf("%s has %d rows after that, want %d", table, n, want)
		}
	}
	if n := a.log("team deleted", strings.Replace(strings.TrimPrefix(red, "/"), "teams/", "team ", 1)); n != 1 {
		t.Errorf("%d entries in the audit log", n)
	}
}

// A note and its notebook always belong to the same user or team. Otherwise a note of one user would be listed in a
// notebook of the team, or a note of the team would be in a notebook that only one user can open.
func TestNotebookOfTheSameOwner(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna") // she may change everything here
	red := a.team("red", map[string]string{"anna": "manager"})
	blue := a.team("blue", map[string]string{"anna": "member"})
	owners := []string{a.ids["anna"], strings.TrimPrefix(red, "/teams/"), strings.TrimPrefix(blue, "/teams/")}
	var notes, books []string
	for i, column := range []string{"owner_id", "team_id", "team_id"} {
		note, err := a.insert("INSERT INTO notes ("+column+", title, text) VALUES (?, 'A note', '')", owners[i])
		if err != nil {
			t.Fatal(err)
		}
		book, err := a.insert("INSERT INTO notebooks ("+column+", name) VALUES (?, 'A notebook')", owners[i])
		if err != nil {
			t.Fatal(err)
		}
		notes, books = append(notes, "/notes/"+note), append(books, "/notebooks/"+book)
	}
	for i, note := range notes {
		page := anna.want(200, note, nil)
		for j, book := range books {
			want := http.StatusNotFound
			if i == j {
				want = http.StatusSeeOther
			}
			anna.want(want, book+note, url.Values{})
			if offered := strings.Contains(page, `action="`+book+note+`"`); offered != (i == j) {
				t.Errorf("%s offers %s: %v", note, book, offered)
			}
		}
	}
	if n := a.count("SELECT COUNT(*) FROM notes o JOIN notebooks b ON b.id = o.notebook_id WHERE b.owner_id <=> o.owner_id AND b.team_id <=> o.team_id"); n != 3 {
		t.Errorf("%d notes are in the right notebook, want 3", n)
	}
}

// The lists have everything of the user and of the teams, once and in order. The export has only what belongs to the user.
func TestListsWithTeams(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	anna := a.as(a.server().Handler, "anna")
	red := a.team("Red <b>", map[string]string{"anna": "manager", "ben": "member"})
	blue := a.team("Blue", map[string]string{"anna": "member", "ben": "manager"})
	for i, address := range []string{red, "", blue, ""} {
		anna.want(303, address+"/notes", url.Values{"title": {fmt.Sprintf("Note %d", i)}})
		anna.want(303, address+"/notebooks", url.Values{"name": {fmt.Sprintf("Book %d", 9-i)}})
	}
	lines := func(page, word string) (found []string) {
		for line := range strings.Lines(page) {
			if _, text, ok := strings.Cut(line, `">`+word); ok {
				found = append(found, strings.NewReplacer("</a>", "", "</li>", "").Replace(strings.TrimSpace(text)))
			}
		}
		return found
	}
	page := anna.want(200, "/notes", nil)
	if got, want := lines(page, "Note "), []string{"0, team Red &lt;b&gt;", "1", "2, team Blue", "3"}; !slices.Equal(got, want) {
		t.Errorf("the notes are %q, want %q", got, want)
	}
	page = anna.want(200, "/notebooks", nil)
	if got, want := lines(page, "Book "), []string{"6", "7, team Blue", "8", "9, team Red &lt;b&gt;"}; !slices.Equal(got, want) {
		t.Errorf("the notebooks are %q, want %q", got, want)
	}
	if file := anna.want(200, "/export", nil); strings.Contains(file, "Note 0") || !strings.Contains(file, "Note 1") || strings.Contains(file, "Note 2") {
		t.Errorf("the export does not have just the notes of anna: %s", file)
	}
}
