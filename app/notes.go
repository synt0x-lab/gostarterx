package app

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"unicode/utf8"
)

type note struct {
	ID, Title, Text, Notebook string
	Team                      string // its name, or empty if the note belongs to one user
	Shared                    bool
}

func (n *note) columns() []any {
	return []any{&n.ID, &n.Title, &n.Text, &n.Notebook, &n.Team, &n.Shared}
}

type notebook struct{ ID, Name, Team string }

func (b *notebook) columns() []any { return []any{&b.ID, &b.Name, &b.Team} }

// mine is the condition for a note or a notebook o that belongs to the user, or to a team of the user. It is only
// here, so that no query can have a wrong one. It wants the number of the user twice.
//
// For a list of everything, MySQL would read the whole table because of the OR. So a list asks for each half alone, and
// puts them together with UNION ALL. Nothing is there twice, because a note has exactly one owner.
const (
	ofUser  = "o.owner_id = ?"
	ofTeams = "o.team_id IN (SELECT m.team_id FROM members m WHERE m.user_id = ?)"
	mine    = "(" + ofUser + " OR " + ofTeams + ")"
)

// Every query names the user, although guard has asked already. So one mistake alone opens nothing.
const (
	noteColumns = ` o.id, o.title, o.text, COALESCE(b.name, ''), COALESCE(t.name, ''), o.share_hash IS NOT NULL
		FROM notes o LEFT JOIN notebooks b ON b.id = o.notebook_id LEFT JOIN teams t ON t.id = o.team_id `
	selectNotes = "SELECT" + noteColumns
	// Most notes belong to no team. From that, MySQL concludes that the index of the teams is of no use, and reads the
	// whole table. So the query names the index.
	notesOf    = selectNotes + "WHERE " + ofUser + " UNION ALL SELECT /*+ INDEX(o team_id) */" + noteColumns + "WHERE " + ofTeams + " ORDER BY id"
	notesIn    = selectNotes + "WHERE o.notebook_id = ? AND " + mine + " ORDER BY o.id"
	findNote   = selectNotes + "WHERE o.id = ? AND " + mine
	updateNote = "UPDATE notes o SET o.title = ?, o.text = ? WHERE o.id = ? AND " + mine
	removeNote = "DELETE o FROM notes o WHERE o.id = ? AND " + mine
	setShare   = "UPDATE notes o SET o.share_hash = ? WHERE o.id = ? AND " + mine
	// The export leaves the notes of teams out.
	ownNotes = selectNotes + "WHERE " + ofUser + " ORDER BY o.id"

	selectNotebooks = "SELECT o.id, o.name, COALESCE(t.name, '') FROM notebooks o LEFT JOIN teams t ON t.id = o.team_id "
	notebooksOf     = selectNotebooks + "WHERE " + ofUser + " UNION ALL " + selectNotebooks + "WHERE " + ofTeams + " ORDER BY name, id"
	findNotebook    = selectNotebooks + "WHERE o.id = ? AND " + mine
	// IGNORE, because it does no harm to create a notebook twice.
	createNotebook = "INSERT IGNORE INTO notebooks (owner_id, name) VALUES (?, ?)"
	// A note fits into a notebook b if both belong to the same user or to the same team.
	sameOwner    = "b.owner_id <=> o.owner_id AND b.team_id <=> o.team_id"
	notebooksFor = "SELECT b.id, b.name, '' FROM notebooks b JOIN notes o ON " + sameOwner + " WHERE o.id = ? AND " + mine + " ORDER BY b.name"

	putInNotebook = "UPDATE notes o JOIN notebooks b ON " + sameOwner + " SET o.notebook_id = b.id WHERE b.id = ? AND o.id = ? AND " + mine
)

func (a *App) listNotes(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, (*note).columns, notesOf, userID(r), userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "notes", list)
}

// noteIn reads the form of a note.
func noteIn(r *http.Request) (note, error) {
	n := note{Title: field(r, "title"), Text: field(r, "text")}
	return n, goodNote(n)
}

func goodNote(n note) error {
	if c := utf8.RuneCountInString(n.Title); c < 1 || c > 200 {
		return wrongInput("The title needs 1 to 200 characters.")
	}
	if len(n.Text) > maxText {
		return wrongInput("The text is too long. It can have 60,000 plain letters, and fewer with accents or of other alphabets.")
	}
	return nil
}

func (a *App) addNote(w http.ResponseWriter, r *http.Request) error {
	n, err := noteIn(r)
	if err != nil {
		return err
	}
	res, err := a.db.ExecContext(r.Context(), "INSERT INTO notes (owner_id, title, text) VALUES (?, ?, ?)", userID(r), n.Title, n.Text)
	if err != nil {
		return err
	}
	id, err := newID(res)
	if err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}

func (a *App) showNote(w http.ResponseWriter, r *http.Request) error {
	var n note
	err := a.db.QueryRowContext(r.Context(), findNote, r.PathValue("id"), userID(r), userID(r)).Scan(n.columns()...)
	if err != nil {
		return err
	}
	books, err := rows(r.Context(), a.db, (*notebook).columns, notebooksFor, n.ID, userID(r), userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "note", struct {
		note
		Notebooks []notebook
	}{n, books})
}

func (a *App) editNote(w http.ResponseWriter, r *http.Request) error {
	n, err := noteIn(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := oneRow(a.db.ExecContext(r.Context(), updateNote, n.Title, n.Text, id, userID(r), userID(r))); err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}

func (a *App) deleteNote(w http.ResponseWriter, r *http.Request) error {
	if err := oneRow(a.db.ExecContext(r.Context(), removeNote, r.PathValue("id"), userID(r), userID(r))); err != nil {
		return err
	}
	if r.Method == http.MethodDelete {
		w.WriteHeader(http.StatusNoContent) // a program needs no page
		return nil
	}
	return seeOther(w, r, "/notes")
}

// shareNote makes a link with which everybody can read the note, and shows it once. An older link stops working.
func (a *App) shareNote(w http.ResponseWriter, r *http.Request) error {
	id, code := r.PathValue("id"), rand.Text()
	if err := a.share(r, hashOf(code), "note shared"); err != nil {
		return err
	}
	return a.page(w, r, "share", a.PublicURL.JoinPath("shared", id).String()+"?code="+code)
}

func (a *App) unshareNote(w http.ResponseWriter, r *http.Request) error {
	if err := a.share(r, nil, "note no longer shared"); err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+r.PathValue("id"))
}

func (a *App) share(r *http.Request, hash []byte, action string) error {
	id := r.PathValue("id")
	return a.asAllowed(r, "", func(tx *sql.Tx) error {
		if err := oneRow(tx.ExecContext(r.Context(), setShare, hash, id, userID(r), userID(r))); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: action, about: "note " + id})
	})
}

// A note of a team has no owner who could be disabled.
const findShared = `SELECT o.title, o.text FROM notes o LEFT JOIN users u ON u.id = o.owner_id
	WHERE o.id = ? AND o.share_hash = ? AND NOT COALESCE(u.disabled, FALSE)`

func (a *App) showShared(w http.ResponseWriter, r *http.Request) error {
	var n note
	code := hashOf(r.URL.Query().Get("code"))
	if err := a.db.QueryRowContext(r.Context(), findShared, r.PathValue("id"), code).Scan(&n.Title, &n.Text); err != nil {
		return err
	}
	return a.page(w, r, "shared", n)
}

func (a *App) listNotebooks(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, (*notebook).columns, notebooksOf, userID(r), userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "notebooks", list)
}

func (a *App) addNotebook(w http.ResponseWriter, r *http.Request) error {
	name := field(r, "name")
	if err := goodName(name); err != nil {
		return err
	}
	if _, err := a.db.ExecContext(r.Context(), createNotebook, userID(r), name); err != nil {
		return err
	}
	return seeOther(w, r, "/notebooks?done=notebook")
}

func (a *App) showNotebook(w http.ResponseWriter, r *http.Request) error {
	var b notebook
	if err := a.db.QueryRowContext(r.Context(), findNotebook, r.PathValue("id"), userID(r), userID(r)).Scan(b.columns()...); err != nil {
		return err
	}
	list, err := rows(r.Context(), a.db, (*note).columns, notesIn, b.ID, userID(r), userID(r))
	if err != nil {
		return err
	}
	return a.page(w, r, "notebook", struct {
		notebook
		Notes []note
	}{b, list})
}

func (a *App) moveNote(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("note")
	if err := oneRow(a.db.ExecContext(r.Context(), putInNotebook, r.PathValue("notebook"), id, userID(r), userID(r))); err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}
