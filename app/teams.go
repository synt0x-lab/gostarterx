package app

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"
)

// A team owns notes and notebooks, and every member reads and writes them. A manager also decides who is in the team.

// invitationLife is how long somebody can accept an invitation.
const invitationLife = 7 * 24 * time.Hour

// Every query names the user, although guard has asked already. In all of them, o is the object, and m says that the
// user is in its team.
const (
	asManager = "m.user_id = ? AND m.role = 'manager'"
	inTeamOf  = " JOIN members m ON m.team_id = o.team_id "
	managed   = inTeamOf + "WHERE o.id = ? AND " + asManager
	// invited is an invitation for the address of the user that is not over.
	invited = `FROM invitations o JOIN users u ON u.email = o.email
		WHERE o.id = ? AND u.id = ? AND o.expires_at > UTC_TIMESTAMP(6)`

	teamsOf       = "SELECT o.id, o.name FROM teams o JOIN members m ON m.team_id = o.id WHERE m.user_id = ? ORDER BY o.name, o.id"
	findTeam      = "SELECT o.id, o.name, m.role = 'manager' FROM teams o JOIN members m ON m.team_id = o.id WHERE o.id = ? AND m.user_id = ?"
	removeTeam    = "DELETE o FROM teams o JOIN members m ON m.team_id = o.id WHERE o.id = ? AND " + asManager
	teamNotes     = selectNotes + "WHERE o.team_id = ? AND " + mine + " ORDER BY o.id"
	teamNotebooks = selectNotebooks + "WHERE o.team_id = ? AND " + mine + " ORDER BY o.name"
	addToTeam     = "INSERT INTO notes (team_id, title, text) SELECT m.team_id, ?, ? FROM members m WHERE m.team_id = ? AND m.user_id = ?"
	// IGNORE, because it does no harm to create a notebook twice.
	addTeamBook = "INSERT IGNORE INTO notebooks (team_id, name) SELECT m.team_id, ? FROM members m WHERE m.team_id = ? AND m.user_id = ?"

	membersOf = `SELECT o.id, o.user_id, u.name, u.email, o.role = 'manager' FROM members o JOIN users u ON u.id = o.user_id` +
		inTeamOf + "WHERE o.team_id = ? AND m.user_id = ? ORDER BY o.id"
	findMember   = "SELECT o.team_id, o.user_id FROM members o" + managed
	setMember    = "UPDATE members o" + inTeamOf + "SET o.role = ? WHERE o.id = ? AND " + asManager
	removeMember = "DELETE o FROM members o" + managed
	leaveTeam    = "DELETE FROM members WHERE team_id = ? AND user_id = ?"

	invitationsOf = `SELECT o.id, t.name, DATE(o.expires_at) FROM invitations o JOIN teams t ON t.id = o.team_id JOIN users u ON u.email = o.email
		WHERE u.id = ? AND o.expires_at > UTC_TIMESTAMP(6) ORDER BY o.id`
	invitationsFrom = "SELECT o.id, o.email, DATE(o.expires_at) FROM invitations o" + inTeamOf +
		"WHERE o.team_id = ? AND " + asManager + " AND o.expires_at > UTC_TIMESTAMP(6) ORDER BY o.id"
	replaceInvitation = "DELETE o FROM invitations o" + inTeamOf + "WHERE o.team_id = ? AND o.email = ? AND " + asManager
	addInvitation     = `INSERT INTO invitations (team_id, email, expires_at)
		SELECT m.team_id, ?, UTC_TIMESTAMP(6) + INTERVAL ? SECOND FROM members m WHERE m.team_id = ? AND ` + asManager
	findSent       = "SELECT o.team_id FROM invitations o" + managed
	withdraw       = "DELETE o FROM invitations o" + managed
	findInvitation = "SELECT o.team_id " + invited
	// Whoever is in the team already keeps the role.
	join = "INSERT INTO members (team_id, user_id, role) SELECT o.team_id, u.id, 'member' " + invited +
		" ON DUPLICATE KEY UPDATE role = members.role"
	useInvitation = "DELETE o " + invited
)

type team struct {
	ID, Name string
	Manager  bool
}

type member struct {
	ID, UserID, Name, Email string
	Manager                 bool
}

func (m *member) columns() []any { return []any{&m.ID, &m.UserID, &m.Name, &m.Email, &m.Manager} }

// invitation has the name of the team for the one who gets it, and the address for the one who sent it.
type invitation struct{ ID, Name, Expires string }

func (i *invitation) columns() []any { return []any{&i.ID, &i.Name, &i.Expires} }

func (a *App) listTeams(w http.ResponseWriter, r *http.Request) error {
	teams, err := rows(r.Context(), a.db, func(t *team) []any { return []any{&t.ID, &t.Name} }, teamsOf, userID(r))
	if err != nil {
		return err
	}
	invitations, err := rows(r.Context(), a.db, (*invitation).columns, invitationsOf, userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "teams", struct {
		Teams       []team
		Invitations []invitation
	}{teams, invitations})
}

func (a *App) addTeam(w http.ResponseWriter, r *http.Request) error {
	name := field(r, "name")
	if err := goodName(name); err != nil {
		return err
	}
	var id string
	err := a.asAllowed(r, "", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), "INSERT INTO teams (name) VALUES (?)", name)
		if err != nil {
			return err
		}
		if id, err = newID(res); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "INSERT INTO members (team_id, user_id, role) VALUES (?, ?, 'manager')", id, userID(r)); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: "team created", about: "team " + id})
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/teams/"+id)
}

func newID(res sql.Result) (string, error) {
	id, err := res.LastInsertId()
	return strconv.FormatInt(id, 10), err
}

func (a *App) teamOf(r *http.Request, db database) (team, error) {
	var t team
	err := db.QueryRowContext(r.Context(), findTeam, r.PathValue("id"), userID(r)).Scan(&t.ID, &t.Name, &t.Manager)
	return t, err
}

func (a *App) showTeam(w http.ResponseWriter, r *http.Request) error {
	t, err := a.teamOf(r, a.db)
	if err != nil {
		return err
	}
	notes, err := rows(r.Context(), a.db, (*note).columns, teamNotes, t.ID, userID(r), userID(r))
	if err != nil {
		return err
	}
	books, err := rows(r.Context(), a.db, (*notebook).columns, teamNotebooks, t.ID, userID(r), userID(r))
	if err != nil {
		return err
	}
	members, err := rows(r.Context(), a.db, (*member).columns, membersOf, t.ID, userID(r))
	if err != nil {
		return err
	}
	invitations, err := rows(r.Context(), a.db, (*invitation).columns, invitationsFrom, t.ID, userID(r)) // none if the user is no manager
	if err != nil {
		return err
	}
	return a.page(w, r, "team", struct {
		team
		Notes       []note
		Notebooks   []notebook
		Members     []member
		Invitations []invitation
	}{t, notes, books, members, invitations})
}

func (a *App) addTeamNote(w http.ResponseWriter, r *http.Request) error {
	n, err := noteIn(r)
	if err != nil {
		return err
	}
	res, err := a.db.ExecContext(r.Context(), addToTeam, n.Title, n.Text, r.PathValue("id"), userID(r))
	if err := oneRow(res, err); err != nil {
		return err
	}
	id, err := newID(res)
	if err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}

func (a *App) addTeamNotebook(w http.ResponseWriter, r *http.Request) error {
	name := field(r, "name")
	if err := goodName(name); err != nil {
		return err
	}
	// The insert finds no row if the name is there already, or if the user is not in the team. So ask for the team first.
	t, err := a.teamOf(r, a.db)
	if err != nil {
		return err
	}
	if _, err := a.db.ExecContext(r.Context(), addTeamBook, name, t.ID, userID(r)); err != nil {
		return err
	}
	return seeOther(w, r, "/teams/"+t.ID+"?done=notebook")
}

// inTeam does work while nobody else changes who is in the team, or who is invited. It locks the user first, as
// asAllowed always does, then the team, and then work locks the rest.
func (a *App) inTeam(r *http.Request, team string, work func(tx *sql.Tx) error) error {
	return a.asAllowed(r, "", func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(r.Context(), "SELECT id FROM teams WHERE id = ? FOR UPDATE", team).Scan(&team); err != nil {
			return err
		}
		return work(tx)
	})
}

// changeMembers is inTeam for work that can take a manager away. It keeps nothing if the last one would be gone. A
// manager whose account is disabled does not count. If there is none left for that reason, members can still leave.
func (a *App) changeMembers(r *http.Request, team string, work func(tx *sql.Tx) error) error {
	return a.inTeam(r, team, func(tx *sql.Tx) error {
		managers := func() (n int, err error) {
			err = tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM members m JOIN users u ON u.id = m.user_id
				WHERE m.team_id = ? AND m.role = 'manager' AND NOT u.disabled`, team).Scan(&n)
			return n, err
		}
		before, err := managers()
		if err != nil {
			return err
		}
		if err := work(tx); err != nil {
			return err
		}
		after, err := managers()
		if err == nil && before > 0 && after == 0 {
			return wrongInput("A team needs a manager. Make somebody else a manager first, or delete the team.")
		}
		return err
	})
}

func (a *App) leave(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	err := a.changeMembers(r, id, func(tx *sql.Tx) error {
		if err := oneRow(tx.ExecContext(r.Context(), leaveTeam, id, userID(r))); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: "team left", about: "team " + id})
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/teams?done=left")
}

// changeMember does one thing with a member of a team that the user manages.
func (a *App) changeMember(w http.ResponseWriter, r *http.Request, action, done string, change func(tx *sql.Tx, id string) error) error {
	id := r.PathValue("id")
	var team, who string
	if err := a.db.QueryRowContext(r.Context(), findMember, id, userID(r)).Scan(&team, &who); err != nil {
		return err
	}
	err := a.changeMembers(r, team, func(tx *sql.Tx) error {
		if err := change(tx, id); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: action, about: "team " + team + ", user " + who})
	})
	if err != nil {
		return err
	}
	if who == userID(r) {
		return seeOther(w, r, "/teams?done="+done) // perhaps the page of the team is closed now
	}
	return seeOther(w, r, "/teams/"+team+"?done="+done)
}

func (a *App) setMemberRole(w http.ResponseWriter, r *http.Request) error {
	role := field(r, "role")
	if role != "member" && role != "manager" {
		return wrongInput("There is no such role.")
	}
	return a.changeMember(w, r, "team role "+role, "role", func(tx *sql.Tx, id string) error {
		return oneRow(tx.ExecContext(r.Context(), setMember, role, id, userID(r)))
	})
}

func (a *App) dropMember(w http.ResponseWriter, r *http.Request) error {
	return a.changeMember(w, r, "team member removed", "removed", func(tx *sql.Tx, id string) error {
		return oneRow(tx.ExecContext(r.Context(), removeMember, id, userID(r)))
	})
}

// deleteTeam also deletes all notes and notebooks of the team. So the user has to write its name.
func (a *App) deleteTeam(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	err := a.inTeam(r, id, func(tx *sql.Tx) error {
		t, err := a.teamOf(r, tx)
		if err != nil {
			return err
		}
		if field(r, "name") != t.Name {
			return wrongInput("This is not the name of the team, so nothing was deleted.")
		}
		if err := oneRow(tx.ExecContext(r.Context(), removeTeam, id, userID(r))); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: "team deleted", about: "team " + id})
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/teams?done=deleted")
}

// invite gives the same answer whether there is an account for the address or not.
func (a *App) invite(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	email, err := cleanEmail(field(r, "email"))
	if err != nil {
		return err
	}
	if !a.mayMail(r, email) {
		return tooMany
	}
	err = a.inTeam(r, id, func(tx *sql.Tx) error {
		// An older invitation is usually not there, so this is without oneRow.
		if _, err := tx.ExecContext(r.Context(), replaceInvitation, id, email, userID(r)); err != nil {
			return err
		}
		res, err := tx.ExecContext(r.Context(), addInvitation, email, int(invitationLife.Seconds()), id, userID(r))
		if err := oneRow(res, err); err != nil {
			return err
		}
		number, err := newID(res)
		if err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: "invitation sent", about: "team " + id + ", invitation " + number})
	})
	if err != nil {
		return err
	}
	// The e-mail has no secret, and no name of the team or the user: otherwise everybody could send a text of their own
	// through us.
	if !a.queue.add(func(context.Context) error {
		return a.Send(email, "An invitation to a team", "Somebody invites you to a team. To see it, sign in or register with this address, within a week:\r\n\r\n"+
			a.PublicURL.JoinPath("teams").String())
	}) {
		return problem{http.StatusServiceUnavailable, "The invitation is there, but the e-mail was not sent. Try again in a few minutes."}
	}
	return seeOther(w, r, "/teams/"+id+"?done=invited")
}

// answerInvitation is for the one who sent an invitation or got it. find gives the team, if it is theirs.
func (a *App) answerInvitation(r *http.Request, action, find string, queries ...string) (team string, err error) {
	id := r.PathValue("id")
	if err := a.db.QueryRowContext(r.Context(), find, id, userID(r)).Scan(&team); err != nil {
		return "", err
	}
	return team, a.inTeam(r, team, func(tx *sql.Tx) error {
		for _, query := range queries {
			if err := oneRow(tx.ExecContext(r.Context(), query, id, userID(r))); err != nil {
				return err
			}
		}
		return a.audit(r, tx, event{user: userID(r), action: action, about: "team " + team + ", invitation " + id})
	})
}

func (a *App) acceptInvitation(w http.ResponseWriter, r *http.Request) error {
	team, err := a.answerInvitation(r, "invitation accepted", findInvitation, join, useInvitation)
	if err != nil {
		return err
	}
	return seeOther(w, r, "/teams/"+team+"?done=joined")
}

func (a *App) declineInvitation(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.answerInvitation(r, "invitation declined", findInvitation, useInvitation); err != nil {
		return err
	}
	return seeOther(w, r, "/teams?done=declined")
}

func (a *App) withdrawInvitation(w http.ResponseWriter, r *http.Request) error {
	team, err := a.answerInvitation(r, "invitation withdrawn", findSent, withdraw)
	if err != nil {
		return err
	}
	return seeOther(w, r, "/teams/"+team+"?done=withdrawn")
}
