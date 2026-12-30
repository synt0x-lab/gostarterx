# Rules for coding agents

A small Go web application. Its tests attack it with [GoHardenX](https://github.com/synt0x-lab/gohardenx). They are the
specification of who may do what: make the code fit them, and not the other way round.

## Check your work

```sh
go vet ./... && go test ./...
```

This needs Docker and takes about a minute. It must be green before you say that you are done. While you work, `go test ./app -run
TestSecurity` is faster.

## A new or changed route

All of these, in this order:

1. A line in `routes` in `app/app.go` with the narrowest rule that works. For an object of a user, that is `owner(…)`.
2. Each query for an object of a user has `owner_id = ?`, also behind `owner(…)`. Each write goes through `oneRow`.
3. In `app/security_test.go`: an entry in `Requests` if the route has a form, with a text in `Shows` that only a successful answer
   has. An entry in `Objects` for a new kind of object.
4. In `TestDefences` in `app/defences_test.go`: the route in the line of each defence that holds it. Use `Unproven` only if there
   is no defence to take out, and say why.
5. If the change of permissions is what the user asked for: `GOHARDENX_UPDATE=snapshot go test ./app -run TestSecurity`. Then **show
   the user the difference** in `app/testdata/permissions.json`, because no test can notice a wrong rule.

## If a test is red

- `BROKEN` is an attack that succeeded. Repair the application.
- Never make it green by updating the snapshot, by a wider rule, by `Off`, `Exceptions`, `LeftOut` or `SkipChecks`, by a
  weaker test, or by removing a route from a proof. If you think that one of these is right, ask the user first.
- `INCONCLUSIVE` means that the test could not judge. Repair the test data, such as a body in `Requests`.
- `UNGUARDED` or `UNPROVEN` means that no attack notices a missing defence. Name the right defence for the route.

## Do not

- register a route outside `routes`, or put a handler in front of the one that `guard` returns;
- build SQL from values, turn text of users into `template.HTML`, or add a script or a style inside a page;
- write a password, a code, a token or a full address (`r.URL`) into a log or into `audit_log`;
- build a link from `r.Host`: use `PublicURL`;
- tell whether an account exists, in a text, a status or an e-mail to somebody else;
- change a file in `app/migrations` that has run already: add a new one, with a `GRANT` for each new table;
- add a dependency or change a version without asking.

## Two requests at the same time

What gives access that lasts, such as a token or a role, is written inside `asAllowed`. Whoever locks rows locks the user first, and
then sessions, tokens and links. `app/race_test.go` has the pattern for a test.
