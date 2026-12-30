# Security policy

*If you began your own project with this repository, put your own contact here.*

Please report these privately:

- somebody can read or change what belongs to another user, or gets a role, a session or an API token of somebody else;
- a password, a code or a token in the log, in the audit log or in an answer where it does not belong;
- a way past a defence that [THREATS.md](THREATS.md) names;
- a defence that can be removed while all tests stay green, although THREATS.md says that a test shows it.

What THREATS.md lists as not covered is known. An [issue](https://github.com/synt0x-lab/gostarterx/issues) is fine for that, and
for everything else. If the problem is in package `guard` or `attack`, report it to
[GoHardenX](https://github.com/synt0x-lab/gohardenx/blob/main/SECURITY.md).

**Please do not open a public issue for a security problem.** Use GitHub's private vulnerability reporting on this
repository, or write to **synt0xlab@gmail.com**. Say which commit you used and how to repeat it, and please send no real
passwords or data. You will get an answer within 5 working days.

Only the newest state of the branch `main` gets repairs. A copy does not get them by itself: look here from time to time.
