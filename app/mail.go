package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"
)

// SMTP is a server that sends e-mails.
type SMTP struct {
	Server         string // host and port, such as smtp.example.com:587
	User, Password string // empty if the server wants none
	From           string
	WithoutTLS     bool // only for a server on your own computer
}

// Send sends an e-mail, or gives up after half a minute.
func (s SMTP) Send(to, subject, text string) error {
	host, _, err := net.SplitHostPort(s.Server)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", s.Server, 10*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	// Some servers refuse the usual name, which is "localhost".
	_, domain, _ := strings.Cut(s.From, "@")
	if err := c.Hello(domain); err != nil {
		return err
	}
	// Without TLS, somebody on the way could read the links. So it is an error if the server has none.
	if has, _ := c.Extension("STARTTLS"); has || !s.WithoutTLS {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.User != "" {
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Password, host)); err != nil {
			return err
		}
	}
	if err := errors.Join(c.Mail(s.From), c.Rcpt(to)); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.From, to, subject, time.Now().Format(time.RFC1123Z), rand.Text(), domain, text)
	if err := errors.Join(err, w.Close()); err != nil {
		return err
	}
	return c.Quit()
}

// queue has work for the background. It takes only as much as fits into jobs.
type queue struct {
	mu       sync.Mutex
	closed   bool
	jobs     chan func(context.Context) error
	finished chan struct{}
}

// add returns false if the queue is full, or closed because the program stops.
func (q *queue) add(job func(context.Context) error) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	select {
	case q.jobs <- job:
		return true
	default:
		return false
	}
}

// work does the jobs one after another, until Close.
func (q *queue) work(log *slog.Logger) {
	defer close(q.finished)
	for job := range q.jobs {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		if err := job(ctx); err != nil {
			log.Error("an e-mail was not sent", "error", err)
		}
		cancel()
	}
}

// Close takes no more jobs and waits until all are done, but not longer than ctx.
func (a *App) Close(ctx context.Context) error {
	a.queue.mu.Lock()
	if !a.queue.closed {
		a.queue.closed = true
		close(a.queue.jobs)
	}
	a.queue.mu.Unlock()
	select {
	case <-a.queue.finished:
		return nil
	case <-ctx.Done():
		return errors.New("the program stopped before all e-mails were sent")
	}
}
