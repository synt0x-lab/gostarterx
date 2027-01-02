# What this application is protected against, and what not

What is worth protecting: the notes of each user and of each team, the accounts, and the roles of administrators and managers.
Attackers here are a visitor, a user with an account of their own, somebody who is or was in a team, a program with a stolen API
token, another website that a user opens, and somebody who got a copy of the database.

The last column names a test that turns red without the defence. `GHX-…` is an attack of
[GoHardenX](https://github.com/synt0x-lab/gohardenx#what-it-attacks) in `TestSecurity`, and the others are tests of this repository.

## Who may do what

| Threat | What stops it | Shown by |
|---|---|---|
| A visitor, or a user without the role, opens a page | the rule of the route, in `guard` | `GHX-ACCESS-01`, `02`, `03` |
| A new route has no rule | the program does not start | `TestRouteWithoutRule`, `GHX-RULE-01` |
| A method without a rule, or an address that nobody may use, answers | the request is refused before a handler runs | `GHX-RULE-02`, `GHX-ACCESS-08` |
| A user reads or changes the note, notebook or token of another | `guard` asks for the owner, and the query does too | `GHX-ACCESS-04`, `05`; each alone: `TestEachOwnerCheckAlone` |
| A list or the export has rows of others | the owner in the query | `GHX-ACCESS-06` |
| The answer tells which IDs exist | the same 404 for a foreign and a missing object | `GHX-ACCESS-07` |
| A rule becomes wider by mistake | a file with the permissions, for people to read | the snapshot, `app/testdata/permissions.json` |
| A user sets a role or an owner in a form | each handler reads only its own fields | `GHX-MASS-01` |
| A stolen API token becomes more than that | tokens have roles of their own, and end after 90 days | `GHX-ACCESS-02`, `03`, `TestTokens` |
| No administrator is left | nobody can change the own account there | `TestAdministrator`, `TestTwoAdministrators` |

## Teams

| Threat | What stops it | Shown by |
|---|---|---|
| A user reads or changes what belongs to a team of others | `guard` asks whether the user is in the team, and the query does too, with one condition for all queries | `GHX-ACCESS-04`, `06`; each alone: `TestEachOwnerCheckAlone` |
| A member does what only a manager may: invite, give a role, remove somebody, delete the team | the role in the team is in the rule of the route and in the query | `GHX-ACCESS-04`, `TestRolesInTheTeam` |
| Somebody who left or was removed goes on reading, perhaps with an API token | each request asks the database who is in the team | `TestOutOfTheTeam` |
| Somebody gets into a team without wanting it | an invitation does nothing until it is accepted, and then gives the role of a member | `TestInvitation`, `GHX-ACCESS-04`, `06` |
| Somebody else accepts an invitation, or it is withdrawn or older than a week | it belongs to an e-mail address that the user has confirmed, and there is no secret link | `GHX-ACCESS-04`, `TestInvitation`, `TestInvitationThatIsOver` |
| An invitation tells who has an account | the same answer and the same e-mail in both cases | `TestInvitationTellsNothing` |
| Somebody sends a text of their own to strangers, in our e-mails | the e-mail has no name of the team or the user; the number of e-mails is limited | `TestInvitationTellsNothing`, `TestInvitationLimits` |
| No manager is left, also if two leave at the same moment | a lock on the team; the last manager cannot leave or give up the role | `GHX-RACE-01`, `TestRolesInTheTeam` |
| A note of one user ends up in a notebook of a team, or the other way round | both must have the same owner, and the database allows exactly one owner for each | `TestNotebookOfTheSameOwner`, `TestMigrateWithNotes` |
| An administrator reads the notes of a team | this role is only about accounts | `GHX-ACCESS-04`, `TestTeamWithoutManager` |
| A team is deleted by mistake | the manager has to write its name | `TestDeleteTeam` |

## Logins and links

| Threat | What stops it | Shown by |
|---|---|---|
| Guessing passwords | limits for each address, each account and both; at least 15 characters | `TestLoginLimits`, `TestChangePassword` |
| Finding out who has an account | the same answer at the login, at the registration and for a forgotten password; the rest comes by e-mail | `GHX-LOGIN-02`, `TestWhoGetsWhichMail`, `TestAskForMailWithoutDatabase` |
| A session goes on after the logout, a new password, a disabled account, a lost role or its last hour | each request asks the database | `GHX-SESSION-01` to `05`, `TestSessionsThatAreOver` |
| A request that is on its way outlives its login | a second look inside the transaction | `TestLoginEndsDuringRequest`, `TestLoginWhilePasswordChanges` |
| A session that somebody else knew before the login | a new ID at each login | `GHX-LOGIN-01` |
| Theft of the cookie by a script or without HTTPS | `HttpOnly`, `Secure`, `SameSite`, the name `__Host-` | `GHX-COOKIE-01` to `03` |
| A secret link is guessed, used twice, or used too late | random codes, stored as a hash; links in e-mails work once and for one hour | `GHX-LINK-01`, `02`, `GHX-RACE-01`, `TestPasswordLink`, `TestPasswordLinkWorksOnce` |
| A copy of the database opens accounts | Argon2id for passwords; only hashes of sessions, tokens and codes | `TestStoredPassword` |

## Browsers and requests

| Threat | What stops it | Shown by |
|---|---|---|
| Another website sends a form with the login of the user | `guard` compares the origin; `GET` changes nothing; there is no CORS | `GHX-CSRF-01` to `03`, `GHX-CORS-01`, `02` |
| Text of a user becomes HTML or a script | `html/template`, and a Content-Security-Policy without scripts | `TestPagesEscapeText`, `TestPagesFitThePolicy`, `GHX-HEADER-03` |
| The page is shown inside another one, or its type is guessed | headers of `guard` | `GHX-HEADER-01`, `02`, `04` |
| The next user of the computer finds pages in the cache | `Cache-Control: no-store` | `GHX-CACHE-01`, `02` |
| A link to the login leads to another website | `guard.LocalPath` lets only paths of this application through | `GHX-REDIRECT-01`, `TestLocalPath` |
| Another host name in a request, or in links that we send | `guard` refuses it; links use `PUBLIC_URL` | `GHX-HOST-01`, `TestLinksBeginWithPublicURL` |
| A header names another method | nothing reads such a header | `GHX-METHOD-01` |
| Very large or very slow requests | limits for size and time | `GHX-BODY-01`, `GHX-SLOW-01` to `04`, `TestImportStopsEarly` |

## Behind the application

| Threat | What stops it | Shown by |
|---|---|---|
| SQL injection | every value is a parameter, and never part of the text of a query | no test; read each new query |
| A hole in the application changes tables or the audit log | its database account may not | `TestDatabaseRights` |
| Secrets in logs | the log has the route and not the address | `GHX-LOG-01`, `TestLogHasNoCode`, `TestAuditLog` |
| E-mails on the way | STARTTLS is required, except on your own computer | `TestSMTP` |

## Not covered

- **A stolen password.** There is no second factor, and no list of known passwords.
- **Very many requests from very many addresses.** Put a proxy or a service in front that stops them.
- **Several servers.** Limits for attempts are in the memory of one program, and begin anew with it.
- **The administrators of the server and of MySQL.** Notes are stored as plain text.
- **Whoever has a link to a shared note** can read it, until the owner takes it back. A new password does not end it. For a
  note of a team, every member can take the link back. It goes on working if the member who made it leaves the team.
- **A team whose only manager is disabled.** The members keep their access and can leave, but nobody can invite or remove
  somebody until an administrator enables the account again.
- **E-mails that are lost.** They wait in memory. If the program crashes, the user has to ask again.
- **Backups, and the deletion of an account.** There is no page for either.
- **The proxy in front, the operating system and Docker.**
- **What no attack tries.** The report of `go test ./app -run TestSecurity -v` lists it for each route. How long an answer takes is one example.
