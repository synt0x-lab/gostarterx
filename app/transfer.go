package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	// maxImport is the largest file in bytes.
	maxImport = 5 << 20
	// maxNotes keeps an import short. A small file could have very many notes without a text.
	maxNotes = 5000
)

// noteInFile is a note as in a file of the export.
type noteInFile struct {
	Title    string `json:"title"`
	Text     string `json:"text"`
	Notebook string `json:"notebook,omitempty"`
}

func (a *App) export(w http.ResponseWriter, r *http.Request) error {
	list, err := rows(r.Context(), a.db, (*note).columns, ownNotes, userID(r))
	if err != nil {
		return err
	}
	file := []noteInFile{} // not nil, which would become "null"
	for _, n := range list {
		file = append(file, noteInFile{n.Title, n.Text, n.Notebook})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="notes.json"`)
	return json.NewEncoder(w).Encode(file)
}

// importNotes adds all notes of a file, or none if one is wrong.
func (a *App) importNotes(w http.ResponseWriter, r *http.Request) error {
	upload, _, err := r.FormFile("file")
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return err
	}
	if err != nil {
		return wrongInput("Choose a file.")
	}
	file, err := readNotes(upload)
	if err != nil {
		return err
	}
	err = a.inTransaction(r.Context(), func(tx *sql.Tx) error {
		for i, n := range file {
			err := importNote(r, tx, n)
			var p problem
			if errors.As(err, &p) {
				return wrongInput(fmt.Sprintf("Note %d of the file: %s", i+1, p.text))
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return seeOther(w, r, "/notes?done=import")
}

// readNotes stops at the first note that is too many. In memory, very many empty notes need much more space than
// in the file.
func readNotes(from io.Reader) ([]noteInFile, error) {
	var file []noteInFile
	notOurs := wrongInput("This is not a file from the export.")
	d := json.NewDecoder(from)
	if start, err := d.Token(); err != nil || start != json.Delim('[') {
		return nil, notOurs
	}
	for d.More() {
		if len(file) == maxNotes {
			return nil, wrongInput(fmt.Sprintf("The file has more than %d notes.", maxNotes))
		}
		var n noteInFile
		if err := d.Decode(&n); err != nil {
			return nil, notOurs
		}
		file = append(file, n)
	}
	if _, err := d.Token(); err != nil { // the list has a wrong end
		return nil, notOurs
	}
	return file, nil
}

func importNote(r *http.Request, tx *sql.Tx, n noteInFile) error {
	n.Title = strings.TrimSpace(n.Title)
	if err := goodNote(note{Title: n.Title, Text: n.Text}); err != nil {
		return err
	}
	if n.Notebook != "" {
		if err := goodName(n.Notebook); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), createNotebook, userID(r), n.Notebook); err != nil {
			return err
		}
	}
	// Without a notebook of this name, the inner query is NULL.
	_, err := tx.ExecContext(r.Context(), `INSERT INTO notes (owner_id, notebook_id, title, text)
		VALUES (?, (SELECT id FROM notebooks WHERE owner_id = ? AND name = ?), ?, ?)`, userID(r), userID(r), n.Notebook, n.Title, n.Text)
	return err
}
