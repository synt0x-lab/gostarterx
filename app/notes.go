package app

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"strconv"
	"unicode/utf8"
)

type note struct {
	ID, Title, Text, Notebook string
	Shared                    bool
}

func (n *note) columns() []any { return []any{&n.ID, &n.Title, &n.Text, &n.Notebook, &n.Shared} }

type notebook struct{ ID, Name string }

func (b *notebook) columns() []any { return []any{&b.ID, &b.Name} }

// Every query names the owner, although guard has asked already. So one mistake alone opens nothing.
const (
	selectNotes = `SELECT n.id, n.title, n.text, COALESCE(b.name, ''), n.share_hash IS NOT NULL
		FROM notes n LEFT JOIN notebooks b ON b.id = n.notebook_id `
	notesOf      = selectNotes + "WHERE n.owner_id = ? ORDER BY n.id"
	notesIn      = selectNotes + "WHERE n.notebook_id = ? AND n.owner_id = ? ORDER BY n.id"
	findNote     = selectNotes + "WHERE n.id = ? AND n.owner_id = ?"
	notebooksOf  = "SELECT id, name FROM notebooks WHERE owner_id = ? ORDER BY name"
	findNotebook = "SELECT id, name FROM notebooks WHERE id = ? AND owner_id = ?"
	// IGNORE, because it does no harm to create a notebook twice.
	createNotebook = "INSERT IGNORE INTO notebooks (owner_id, name) VALUES (?, ?)"
	// The notebook must belong to the owner of the note.
	putInNotebook = `UPDATE notes n JOIN notebooks b ON b.owner_id = n.owner_id SET n.notebook_id = b.id
		WHERE b.id = ? AND n.id = ? AND n.owner_id = ?`
	setShare   = "UPDATE notes SET share_hash = ? WHERE id = ? AND owner_id = ?"
	updateNote = "UPDATE notes SET title = ?, text = ? WHERE id = ? AND owner_id = ?"
	removeNote = "DELETE FROM notes WHERE id = ? AND owner_id = ?"
)

func (a *App) listNotes(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, (*note).columns, notesOf, userID(r))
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
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+strconv.FormatInt(id, 10))
}

func (a *App) showNote(w http.ResponseWriter, r *http.Request) error {
	var n note
	err := a.db.QueryRowContext(r.Context(), findNote, r.PathValue("id"), userID(r)).Scan(n.columns()...)
	if err != nil {
		return err
	}
	books, err := rows(r.Context(), a.db, (*notebook).columns, notebooksOf, userID(r))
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
	if err := oneRow(a.db.ExecContext(r.Context(), updateNote, n.Title, n.Text, id, userID(r))); err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}

func (a *App) deleteNote(w http.ResponseWriter, r *http.Request) error {
	if err := oneRow(a.db.ExecContext(r.Context(), removeNote, r.PathValue("id"), userID(r))); err != nil {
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
		if err := oneRow(tx.ExecContext(r.Context(), setShare, hash, id, userID(r))); err != nil {
			return err
		}
		return a.audit(r, tx, event{user: userID(r), action: action, about: "note " + id})
	})
}

const findShared = `SELECT n.title, n.text FROM notes n JOIN users u ON u.id = n.owner_id
	WHERE n.id = ? AND n.share_hash = ? AND NOT u.disabled`

func (a *App) showShared(w http.ResponseWriter, r *http.Request) error {
	var n note
	code := hashOf(r.URL.Query().Get("code"))
	if err := a.db.QueryRowContext(r.Context(), findShared, r.PathValue("id"), code).Scan(&n.Title, &n.Text); err != nil {
		return err
	}
	return a.page(w, r, "shared", n)
}

func (a *App) listNotebooks(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, (*notebook).columns, notebooksOf, userID(r))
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
	if err := a.db.QueryRowContext(r.Context(), findNotebook, r.PathValue("id"), userID(r)).Scan(b.columns()...); err != nil {
		return err
	}
	list, err := rows(r.Context(), a.db, (*note).columns, notesIn, b.ID, userID(r))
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
	if err := oneRow(a.db.ExecContext(r.Context(), putInNotebook, r.PathValue("notebook"), id, userID(r))); err != nil {
		return err
	}
	return seeOther(w, r, "/notes/"+id)
}
