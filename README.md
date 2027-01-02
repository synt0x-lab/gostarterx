# GoStarterX

GoStarterX is a small, complete web application in Go that you copy to begin your own. People register, write notes
for themselves or in a team, share them with a secret link, and let programs in with API tokens.

Its tests attack it. [GoHardenX](https://github.com/synt0x-lab/gohardenx) signs in as each test user, tries on every
route what they may not do, and looks whether it worked. Each of the 44 attacks of GoHardenX v0.9.1 has something to
try here. So your own project starts with this:

- **Without a rule, the program does not start.** Every route says who may use it, in one list. If a new one does not, you
  get an error instead of an open page.
- **A note belongs to one user or to a team.** The attacks try both: a stranger, somebody from another team, and a member who
  wants to do what only a manager may.
- **A lost defence turns the tests red.** Remove the check of the owner, a flag of the cookie or the limit of a form, and
  the report names the attack, the route and the user who got in.
- **The tests are tested too.** They take the defences out one by one, and fail if no attack notices.

It uses `net/http`, `html/template` and MySQL, no framework and no JavaScript. There are three dependencies: GoHardenX, the
MySQL driver and `golang.org/x/crypto`.

**Green tests are no proof that an application is secure.** They say that these attacks did not succeed, with the rules
that you wrote. [THREATS.md](THREATS.md) lists what is covered, and what is not.

## Try it

You need a recent [Go](https://go.dev/dl/), Git and Docker with Compose 2.23.1 or later. No account, no `.env` file.

### 1. Start it

```sh
git clone https://github.com/synt0x-lab/gostarterx
cd gostarterx
docker compose up --build --detach --wait
```

Open <http://localhost:8080> and choose *Register*. The e-mail does not leave your computer: it is at
<http://localhost:8025>. Open its link, choose a name and a password, sign in, and write a note.

To see the page for administrators, give yourself the role and reload:

```sh
docker compose run --rm app admin you@example.com
```

Safari may not keep the login on `http://localhost`. Firefox and Chrome do.

### 2. Attack it

```sh
go test ./app -run TestSecurity
```

The test starts a MySQL of its own in Docker and removes it at the end. The first run also downloads the modules.

### 3. Take a defence out

The folder [patches](patches) has twelve small changes. Each takes one defence out, as it can happen in an ordinary edit. The
first one removes the owner from the query for the list of notes:

```sh
git apply patches/01-list-without-owner.patch
go test ./app -run TestSecurity
```

The application still works, and the page looks the same if you are the only user. The test is red:

```text
BROKEN  GHX-ACCESS-06  GET /notes: a list shows an object of another user [CWE-639]
  actors:   anna, ben, root, carol, anna reads, anna writes
  status:   200
  evidence: the response contained the unique marker of a fresh note that the rule of GET /notes/{id} keeps from this actor
  repeat:   GET /notes as anna, after somebody else created a note (credentials omitted)
  repair:   Filter the list by owner in the query, not in the page.
```

Take it back, and try another one:

```sh
git apply -R patches/01-list-without-owner.patch
```

| Patch | What is gone | What the test reports |
|---|---|---|
| 01 | the owner in the list of notes | `GHX-ACCESS-06` |
| 02 | the check of the address after the login | `GHX-REDIRECT-01` |
| 03 | the flags of the session cookie | `GHX-COOKIE-01` to `03` |
| 04 | the end of the session at the logout | `GHX-SESSION-01` |
| 05 | the end of other logins after a new password | `GHX-SESSION-04` |
| 06 | the secret code of a shared note | `GHX-LINK-01` |
| 07 | the same answer whether an account exists or not | `GHX-LOGIN-02` |
| 08 | the time limits of the server | `GHX-SLOW-01` to `04` |
| 09 | the limit to the fields that a user may change | `GHX-MASS-01` |
| 10 | the right rule for the page for administrators | a difference from the [snapshot](app/testdata/permissions.json) |
| 11 | the user in the condition for teams | `GHX-ACCESS-04`, `GHX-ACCESS-06` |
| 12 | the difference between a member and a manager | `GHX-ACCESS-04` |

`sh patches/check.sh` tries all twelve on copies.

To stop the application, run `docker compose down`. With `--volumes`, that also deletes its data.

## Make it your own

Copy it with **Use this template** on GitHub, or clone it and delete the folder `.git`. Then give the module your own name:

```sh
go mod edit -module github.com/you/yourapp
gofmt -w -r '"github.com/synt0x-lab/gostarterx/app" -> "github.com/you/yourapp/app"' main.go
go test ./...
```

Next:

- Delete the folder `patches`. Its patches fit only the original code. The CI then skips that step.
- Change the name in [compose.yaml](compose.yaml), [Dockerfile](Dockerfile) and `app/pages`, and the contact in
  [SECURITY.md](SECURITY.md).
- Replace the notes by what your application is about. Leave the accounts and the teams, and change them last.

The license, [MIT-0](LICENSE), asks for nothing in return, not even that you name us.

### Where things are

| File | What it has |
|---|---|
| [app/app.go](app/app.go) | **Begin here:** every route with its rule, and the settings of `guard` |
| `app/notes.go`, `app/teams.go`, `app/transfer.go` | notes, notebooks and sharing; teams and invitations; export and import |
| `app/login.go`, `app/register.go`, `app/account.go` | sessions; registration and forgotten passwords; password and API tokens |
| `app/admin.go`, `app/limit.go`, `app/mail.go` | administrators; limits for attempts; e-mails |
| `app/migrations`, `app/pages` | tables as SQL; pages as HTML |
| [app/security_test.go](app/security_test.go) | the attacks: test users, objects and requests |
| [app/defences_test.go](app/defences_test.go) | the defences that are taken out, for each route |

### Add a page

As an example, a program should get a note as plain text.

**1. Write the rule and the handler.** In `routes` in `app/app.go`:

```go
		{"GET /notes/{id}/text", owner("note", reader), a.noteText},
```

`owner` lets only the owner of the note in: the user, or the members of its team. `reader` says with which roles, here also
with an API token that only reads. At the end of `app/notes.go`, and with `"fmt"` in its imports:

```go
// noteText returns a note without a page around it, for a program.
func (a *App) noteText(w http.ResponseWriter, r *http.Request) error {
	var n note
	err := a.db.QueryRowContext(r.Context(), findNote, r.PathValue("id"), userID(r), userID(r)).Scan(n.columns()...)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, err = fmt.Fprintf(w, "%s\n\n%s\n", n.Title, n.Text)
	return err
}
```

The query `findNote` wants the user twice: as the owner of the note, and as a member of its team.

**2. Say which defence holds it.** In `TestDefences` in `app/defences_test.go`, add the route to the line that fits. Here
that is the owner, in `guard` and in the query `findNote`:

```go
		owner("notes", "findNote", "GET /notes/{id}", "GET /notes/{id}/text"),
```

**3. Write down who may use it now, and read it.**

```sh
GOHARDENX_UPDATE=snapshot go test ./app -run TestSecurity
git diff app/testdata/permissions.json
```

The first command fails on purpose. The difference shows each test user with `allowed` or `refused`. **This is the one
step that no test can do for you:** the attacks read the same rules, so they cannot notice that a rule itself is wrong.

**4. Run everything.**

```sh
go test ./...
```

If you leave a step out, the output says which one, and what to add. Some routes need one thing more:

- A form needs an entry in `Requests` in `app/security_test.go`, with its fields.
- A new kind of object needs an entry in `Objects` there, a line in `Owns` in `app/app.go`, and an `owner_id` in its table
  and in each of its queries. If a team can own it too, it also needs a `team_id`, and the condition `mine` from `app/notes.go`
  in its queries. `app/migrations/002_teams.sql` shows the table.
- A new table needs a file such as `app/migrations/003_tags.sql`, with a `GRANT` for the account `app`.

## Who does what

| Part | Where from | Its task |
|---|---|---|
| `guard` | GoHardenX, runs in your program | checks the rule of the route, the owner, the origin and the host of each request, limits its size and its time, and sets the security headers and the flags of the cookie |
| The application | this repository | passwords, sessions, links in e-mails, limits for attempts, and the owner or the team in each query |
| `attack` | GoHardenX, runs only in tests | tries on each route what the rules forbid, and proves with a defence taken out that it notices |
| Own tests | this repository | what `attack` does not try: a login that ends during a request, limits for attempts, who gets which e-mail, what an invitation tells, who has left a team, text shown as HTML, the audit log |

What a copy cannot do is update itself. That is why as much as possible is in `guard`: you get its repairs with
`go get`. For the rest, [Dependabot](.github/dependabot.yml) suggests updates every week, once a version is 14 days old.

## Tests

| Command | What it does |
|---|---|
| `go test ./...` | everything, about two minutes on four cores |
| `go test ./app -run TestSecurity` | only the attacks, less than a minute |
| `go test ./app -run TestDefences -v` | takes the defences out, and shows which attack notices each |

They need Docker, and nothing else. Read the report of `TestSecurity -v` once from beginning to end: it also lists what was
not tried, and why.

[The CI](.github/workflows/ci.yml) runs them for each pull request, together with the race detector, a linter, `govulncheck`, a
search for secrets, the patches, and a start with Docker Compose. For a branch rule, require the check *CI complete*.

## Run it for others

`compose.yaml` is only for your own computer: everybody knows its passwords. The program refuses to start with them if
`PUBLIC_URL` is not `localhost`. The image is built by the [Dockerfile](Dockerfile), has no shell, and does not run as root.

You need MySQL 8.4 with two accounts. `migrate` may change tables, and the application uses `app`, which may not. The
migrations give `app` its rights, table by table:

```sql
CREATE DATABASE gostarterx;
CREATE USER 'migrate'@'%' IDENTIFIED BY '…';
GRANT ALL ON gostarterx.* TO 'migrate'@'%' WITH GRANT OPTION;
CREATE USER 'app'@'%' IDENTIFIED BY '…';
```

Run `gostarterx migrate` before each new version, and `gostarterx admin you@example.com` once.

| Variable | Example | |
|---|---|---|
| `PUBLIC_URL` | `https://notes.example.com` | the address in the browser; `https` is required |
| `DATABASE` | `app:…@tcp(db.internal)/gostarterx?tls=true` | the account of the application |
| `MIGRATE_DATABASE` | `migrate:…@tcp(db.internal)/gostarterx?tls=true` | only for `migrate` |
| `SMTP_SERVER` | `smtp.example.com:587` | a server with STARTTLS |
| `SMTP_USER`, `SMTP_PASSWORD` | | empty if the server asks for none |
| `MAIL_FROM` | `notes@example.com` | the sender |
| `TRUSTED_PROXY` | `10.0.0.5` or `10.0.0.0/24` | the proxy in front, so that limits count the address of the user |
| `HSTS` | `8760h` | how long browsers must use HTTPS; empty leaves it out |

The program listens on port 8080 without TLS, so put a proxy such as Caddy or nginx in front, and let nobody else reach that
port. Take backups of the database. The limits for attempts and the queue for e-mails are in memory: they begin anew with
the program, and several servers do not share them.

## Help

Questions and errors: [issues](https://github.com/synt0x-lab/gostarterx/issues). For a security problem, see
[SECURITY.md](SECURITY.md).
