package app

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/attack"
)

// TestDefences takes each defence out and expects that an attack succeeds then. So we know that TestSecurity
// notices if somebody removes one.
func TestDefences(t *testing.T) {
	t.Parallel()
	for _, group := range [][]string{
		{"headers", "cache", "host"},
		{"csrf", "body", "roles"},
		{"owner", "list", "login"},
		{"time"},
	} {
		t.Run(strings.Join(group, ","), func(t *testing.T) {
			t.Parallel()
			attack.Prove(t, without, group...)
		})
	}
}

// without builds the application without the defence that off names. If off is empty, it is complete.
func without(t *testing.T, off string) attack.Spec {
	a, trace := newTestApp(t), &attack.Trace{}
	rules := maps.Clone(a.rules) // what should be, also if the application gets a wrong rule below
	everybody := strings.NewReplacer("n.owner_id = ?", "? IS NOT NULL", "owner_id = ?", "? IS NOT NULL")
	// anyOwner lets a query find the rows of everybody.
	anyOwner := func(queries ...string) {
		var list []attack.Query
		for _, q := range queries {
			list = append(list, attack.Query{Name: q, Old: q, New: everybody.Replace(q)})
		}
		a.db = attack.ReplaceQueries(t, a.db, trace, list...)
	}
	switch off {
	case "owner": // guard and the queries both look at the owner, so both must go
		anyOwner(findNote, updateNote, removeNote)
	case "list":
		anyOwner(notesOf)
	case "login":
		a.rules["GET /notes"] = access.Public
	}
	server := a.server()
	switch off {
	case "headers", "cache", "host", "csrf", "body", "roles", "owner":
		server.Handler = attack.Without(t, server.Handler, trace, off)
	case "time":
		server = &http.Server{Handler: server.Handler} //nolint:gosec // without time limits on purpose
	case "", "list", "login":
	default:
		t.Fatalf("unknown defence %q", off)
	}
	s := a.spec(server)
	s.Rules, s.Trace = rules, trace
	return s
}
