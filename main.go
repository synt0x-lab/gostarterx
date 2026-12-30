// GoStarterX is a small web application to begin your own with. Its commands are:
//
//	gostarterx                  start the application
//	gostarterx migrate          create or change the tables
//	gostarterx admin <e-mail>   make somebody an administrator
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/synt0x-lab/gostarterx/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gostarterx:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	switch {
	case len(args) == 0:
		return serve(ctx)
	case len(args) == 1 && args[0] == "migrate":
		return app.Migrate(ctx, os.Getenv("MIGRATE_DATABASE"))
	case len(args) == 2 && args[0] == "admin":
		return admin(ctx, args[1])
	}
	return errors.New("use it without a command, with migrate, or with admin <e-mail>")
}

func serve(ctx context.Context) error {
	c, err := settings(os.Getenv)
	if err != nil {
		return err
	}
	db, err := app.Open(ctx, os.Getenv("DATABASE"))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	a := app.New(db, c)
	server, err := a.Server(":8080")
	if err != nil {
		return err
	}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		// First the requests and then their e-mails, both within this time: Docker waits for ten seconds.
		late, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		stopped <- errors.Join(server.Shutdown(late), a.Close(late))
	}()
	slog.Info("open the application at " + c.PublicURL.String())
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func admin(ctx context.Context, email string) error {
	c, err := settings(os.Getenv)
	if err != nil {
		return err
	}
	db, err := app.Open(ctx, os.Getenv("DATABASE"))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	link, err := app.New(db, c).MakeAdmin(ctx, email)
	if err != nil {
		return err
	}
	fmt.Println(email, "is an administrator.")
	if link != "" {
		fmt.Println("Choose a password within an hour:", link)
	}
	return nil
}

// settings reads the environment. A mistake there stops the program, before anybody can use it.
func settings(env func(string) string) (app.Config, error) {
	var c app.Config
	u, err := url.Parse(env("PUBLIC_URL"))
	if err != nil || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		return c, errors.New("PUBLIC_URL must be the address in the browser, such as https://notes.example.com")
	}
	local := u.Hostname() == "localhost"
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return c, errors.New("PUBLIC_URL must begin with https://, because browsers do not keep the login without it")
	}
	if !local && strings.Contains(env("DATABASE"), "dev-only") {
		return c, errors.New("DATABASE has the password from compose.yaml, which everybody knows: choose another one")
	}
	c.PublicURL = u
	smtp := app.SMTP{Server: env("SMTP_SERVER"), User: env("SMTP_USER"), Password: env("SMTP_PASSWORD"), From: env("MAIL_FROM"), WithoutTLS: local}
	host, port, err := net.SplitHostPort(smtp.Server)
	if err != nil || host == "" || port == "" {
		return c, errors.New("SMTP_SERVER must have a port, such as smtp.example.com:587")
	}
	if port == "465" {
		return c, errors.New("SMTP_SERVER cannot use port 465: use the port for STARTTLS, usually 587")
	}
	if from, err := mail.ParseAddress(smtp.From); err != nil || from.Address != smtp.From {
		return c, errors.New("MAIL_FROM must be only an e-mail address, such as notes@example.com")
	}
	c.Send = smtp.Send
	for _, text := range strings.FieldsFunc(env("TRUSTED_PROXY"), func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := proxy(text)
		if err != nil {
			return c, fmt.Errorf("TRUSTED_PROXY must have addresses such as 10.0.0.5 or 10.0.0.0/24: %w", err)
		}
		c.Proxies = append(c.Proxies, p)
	}
	if text := env("HSTS"); text != "" {
		if c.HSTS, err = time.ParseDuration(text); err != nil || c.HSTS < time.Second {
			return c, errors.New("HSTS must be a time such as 8760h, or empty")
		}
	}
	return c, nil
}

func proxy(text string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	return netip.ParsePrefix(text)
}
