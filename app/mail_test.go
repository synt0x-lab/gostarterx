package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// settled returns the e-mails after all jobs so far are done.
func (a *testApp) settled() []sentMail {
	a.t.Helper()
	done := make(chan struct{})
	if !a.queue.add(func(context.Context) error { close(done); return nil }) {
		a.t.Fatal("the queue takes no job")
	}
	<-done
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]sentMail(nil), a.mails...)
}

// TestWhoGetsWhichMail asks for an e-mail in every situation. The page must always be the same.
func TestWhoGetsWhichMail(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	a.addUser("gone", "user")
	if err := a.asRoot(h, "gone", "disable", url.Values{"disabled": {"yes"}}); err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`https://\S+/password/\d+\?code=[A-Z2-7]{26}`)
	var page string
	for _, c := range []struct{ path, email, subject string }{
		{"/register", "new@example.test", "Choose your password"},
		{"/register", "new@example.test", "Choose your password"}, // again, without having used the first link
		{"/register", emailOf("anna"), "You already have an account"},
		{"/register", emailOf("gone"), ""},
		{"/forgot", emailOf("anna"), "Choose your password"},
		{"/forgot", "nobody@example.test", ""},
		{"/forgot", emailOf("gone"), ""},
	} {
		before := len(a.settled())
		w := send(h, "192.0.2.1", c.path, url.Values{"email": {c.email}})
		wantStatus(t, c.path+" "+c.email, w, http.StatusOK)
		body := strings.ReplaceAll(w.Body.String(), c.email, "ADDRESS")
		if page == "" {
			page = body
		}
		if body != page {
			t.Errorf("%s for %s has another answer: %s", c.path, c.email, body)
		}
		mails := a.settled()[before:]
		if c.subject == "" {
			if len(mails) != 0 {
				t.Errorf("%s for %s sent %v", c.path, c.email, mails)
			}
			continue
		}
		if len(mails) != 1 || mails[0].to != c.email || mails[0].subject != c.subject {
			t.Errorf("%s for %s sent %v", c.path, c.email, mails)
			continue
		}
		found := link.FindString(mails[0].text)
		if (found != "") != (c.subject == "Choose your password") || !strings.Contains(mails[0].text, "https://"+testHost+"/") {
			t.Errorf("%s for %s has the wrong link: %s", c.path, c.email, mails[0].text)
		}
		if found != "" {
			wantStatus(t, "the link for "+c.email, send(h, "192.0.2.1", strings.TrimPrefix(found, "https://"+testHost), nil), http.StatusOK)
		}
	}
	for _, path := range []string{"/register", "/forgot"} {
		wantStatus(t, "not an address", send(h, "192.0.2.1", path, url.Values{"email": {"anna"}}), http.StatusUnprocessableEntity)
	}
}

func TestMailLimits(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	a.limits.mailsPerAddress, a.limits.mailsPerIP = 2, 5
	h := a.server().Handler
	ask := func(what, ip, path, email string, want int) {
		t.Helper()
		wantStatus(t, what, send(h, ip, path, url.Values{"email": {email}}), want)
	}
	for _, email := range []string{emailOf("anna"), "nobody@example.test"} { // alike
		ask("first", "192.0.2.1", "/register", email, http.StatusOK)
		ask("second", "192.0.2.1", "/forgot", email, http.StatusOK)
		ask("one too many for the address", "192.0.2.2", "/forgot", email, http.StatusTooManyRequests)
	}
	ask("the last one for the IP", "192.0.2.1", "/register", "one@example.test", http.StatusOK)
	ask("one too many for the IP", "192.0.2.1", "/register", "two@example.test", http.StatusTooManyRequests)
	ask("another IP", "192.0.2.3", "/register", "two@example.test", http.StatusOK)
}

// The answer must not wait for the e-mail. Otherwise its time would tell who has an account.
func TestFullQueue(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	started, release := make(chan struct{}), make(chan struct{})
	a.queue.add(func(context.Context) error { close(started); <-release; return nil })
	<-started
	for i := range cap(a.queue.jobs) {
		wantStatus(t, "while the queue stands still", send(h, "192.0.2.1", "/register", url.Values{"email": {fmt.Sprintf("u%d@example.test", i)}}), http.StatusOK)
	}
	for _, email := range []string{emailOf("anna"), "nobody@example.test"} {
		wantStatus(t, "the queue is full", send(h, "192.0.2.1", "/forgot", url.Values{"email": {email}}), http.StatusServiceUnavailable)
	}
	close(release)
	if err := a.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(a.mails) != cap(a.queue.jobs) {
		t.Errorf("%d e-mails, want %d", len(a.mails), cap(a.queue.jobs))
	}
}

// Whoever asks for an e-mail gets the answer before anybody looks whether there is an account.
func TestAskForMailWithoutDatabase(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"/register", "/forgot"} {
		wantStatus(t, address, send(h, "192.0.2.1", address, url.Values{"email": {emailOf("anna")}}), http.StatusOK)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	a := newTestApp(t)
	h := a.server().Handler
	started, release := make(chan struct{}), make(chan struct{})
	a.queue.add(func(context.Context) error { close(started); <-release; return nil })
	<-started
	wantStatus(t, "before the end", send(h, "192.0.2.1", "/register", url.Values{"email": {"new@example.test"}}), http.StatusOK)

	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.Close(over); err == nil {
		t.Error("Close does not say that e-mails are missing")
	}
	// A request can still run when the time for the end is over.
	wantStatus(t, "after the end", send(h, "192.0.2.1", "/register", url.Values{"email": {"late@example.test"}}), http.StatusServiceUnavailable)
	close(release)
	if err := a.Close(t.Context()); err != nil {
		t.Error(err)
	}
	if len(a.mails) != 1 || a.mails[0].to != "new@example.test" {
		t.Errorf("Close did not wait for the e-mail: %v", a.mails)
	}
}

// smtpServer is a server for one e-mail. It returns its address, and what the client sent.
func smtpServer(t *testing.T) (address string, got func() string) {
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var all bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 test\r\n")
		data := false
		for lines := bufio.NewScanner(conn); lines.Scan(); {
			line := lines.Text()
			all.WriteString(line + "\n")
			switch {
			case data && line != ".":
			case line == "DATA":
				data = true
				_, _ = fmt.Fprint(conn, "354 go on\r\n")
			case line == "QUIT":
				_, _ = fmt.Fprint(conn, "221 bye\r\n")
				return
			default:
				data = false
				_, _ = fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()
	return l.Addr().String(), func() string { _ = l.Close(); <-done; return all.String() }
}

func TestSMTP(t *testing.T) {
	address, got := smtpServer(t)
	if err := (SMTP{Server: address, From: "notes@example.test", WithoutTLS: true}).Send("anna@example.test", "Hello", "one\r\ntwo"); err != nil {
		t.Fatal(err)
	}
	text := got()
	for _, want := range []string{"EHLO example.test\n", "MAIL FROM:<notes@example.test>", "RCPT TO:<anna@example.test>", "\nTo: anna@example.test\n", "\nSubject: Hello\n",
		"\nMIME-Version: 1.0\n", "\nContent-Type: text/plain; charset=utf-8\n", "\n\none\ntwo\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the e-mail does not have %q:\n%s", want, text)
		}
	}
	if !regexp.MustCompile(`\nMessage-ID: <[A-Z2-7]{26}@example\.test>\n`).MatchString(text) {
		t.Errorf("no Message-ID:\n%s", text)
	}

	address, got = smtpServer(t) // it has no TLS
	err := SMTP{Server: address, User: "notes", Password: "secret", From: "notes@example.test"}.Send("anna@example.test", "Hello", "one")
	if text := got(); err == nil || strings.Contains(text, "AUTH") || strings.Contains(text, "MAIL") {
		t.Errorf("without TLS: error %v, and the client sent:\n%s", err, text)
	}
}

// Not parallel, because it changes the log of the whole program.
func TestLogHasNoCode(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	a := newTestApp(t)
	var text string
	a.Send = func(_, _, body string) error { text = body; return errors.New("the mail server is away") }
	h := a.server().Handler
	send(h, "192.0.2.1", "/register", url.Values{"email": {"new@example.test"}})
	a.settled()
	_, code, _ := strings.Cut(strings.Fields(text[strings.Index(text, "https://"):])[0], "code=")
	_ = a.db.Close() // now every request fails
	wantStatus(t, "without a database", send(h, "192.0.2.1", "/password/1?code="+code, nil), http.StatusInternalServerError)
	if !strings.Contains(log.String(), "the mail server is away") || !strings.Contains(log.String(), "a request failed") {
		t.Errorf("the log does not have both errors: %s", &log)
	}
	if code == "" || strings.Contains(log.String(), code) {
		t.Errorf("the log has the code %q: %s", code, &log)
	}
}

// Not parallel, because it takes away what all hashes of passwords share.
func TestLoginWithoutAccountDoesTheSameWork(t *testing.T) {
	a := newTestApp(t)
	h := a.server().Handler
	for range cap(hashing) {
		hashing <- struct{}{}
		defer func() { <-hashing }()
	}
	// No hash can begin. So a login that needs one waits until its time is over, and does not say "wrong".
	for _, email := range []string{emailOf("anna"), "nobody@example.test"} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
		wantStatus(t, email, send(limited, "192.0.2.1", "/login", credentials(email, "wrong")), http.StatusInternalServerError)
		cancel()
	}
}
