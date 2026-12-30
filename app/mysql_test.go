package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// The tests start a MySQL of their own with Docker, in memory, and remove it at the end.
var server struct {
	once      sync.Once
	container string
	address   string // host and port
	root      *sql.DB
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if server.container != "" {
		_ = exec.Command("docker", "kill", server.container).Run()
	}
	os.Exit(code)
}

func startMySQL() (err error) {
	compose, err := os.ReadFile("../compose.yaml") // the same version as there
	if err != nil {
		return err
	}
	image := regexp.MustCompile(`mysql:\S+@sha256:\w+`).FindString(string(compose))
	if image == "" {
		return errors.New("compose.yaml has no image of MySQL with a digest")
	}
	// If the tests crash, nobody stops the container. So it ends by itself after a quarter of an hour.
	out, err := exec.Command("docker", "run", "--rm", "--detach", "--publish", "127.0.0.1::3306", "--tmpfs", "/var/lib/mysql",
		"--env", "MYSQL_ROOT_PASSWORD=test", "--entrypoint", "timeout", image, "900", "docker-entrypoint.sh", "mysqld",
		"--skip-log-bin", "--innodb-flush-log-at-trx-commit=0", "--innodb-doublewrite=OFF", "--innodb-use-native-aio=OFF",
		"--performance-schema=OFF").Output()
	if err != nil {
		return fmt.Errorf("the tests need Docker: %w", err)
	}
	server.container = strings.TrimSpace(string(out))
	if out, err = exec.Command("docker", "port", server.container, "3306/tcp").Output(); err != nil {
		return err
	}
	server.address = strings.TrimSpace(string(out))
	_ = mysql.SetLogger(&mysql.NopLogger{}) // it would report each try below
	for range 120 {
		if server.root, err = Open(context.Background(), "root:test@tcp("+server.address+")/mysql"); err == nil {
			_, err = server.root.Exec("CREATE USER 'app'@'%' IDENTIFIED BY 'test'")
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("MySQL does not answer: %w", err)
}

// newDB returns a new database with all tables, as the application sees it: with the rights of "app".
func newDB(t testing.TB) *sql.DB {
	t.Helper()
	server.once.Do(func() { server.err = startMySQL() })
	if server.err != nil {
		t.Fatal(server.err)
	}
	name := "test_" + strings.ToLower(rand.Text()[:12])
	for _, q := range []string{
		"CREATE DATABASE " + name,
		"CREATE USER " + name + " IDENTIFIED BY 'test'",
		"GRANT ALL ON " + name + ".* TO " + name + " WITH GRANT OPTION", // the account for migrations
	} {
		if _, err := server.root.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(t.Context(), name+":test@tcp("+server.address+")/"+name); err != nil {
		t.Fatal(err)
	}
	db, err := Open(t.Context(), "app:test@tcp("+server.address+")/"+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		_, _ = server.root.Exec("DROP DATABASE " + name)
		_, _ = server.root.Exec("DROP USER " + name)
	})
	return db
}
