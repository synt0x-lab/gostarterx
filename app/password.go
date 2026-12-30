package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// hashCost says how much work it is to try one password. Memory is in KiB.
type hashCost struct {
	memory, rounds uint32
	threads        uint8
}

// usualCost is the second recommended option of RFC 9106, with two threads instead of four.
var usualCost = hashCost{memory: 64 << 10, rounds: 3, threads: 2}

// hashing lets two passwords at a time use that much memory. All others wait.
var hashing = make(chan struct{}, 2)

func (c hashCost) derive(ctx context.Context, password string, salt []byte) ([]byte, error) {
	select {
	case hashing <- struct{}{}:
		defer func() { <-hashing }()
		return argon2.IDKey([]byte(password), salt, c.rounds, c.memory, c.threads, 32), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hashPassword returns one text with the cost, the salt and the hash. So the cost can change later, and
// old passwords still work.
func (a *App) hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // never fails
	key, err := a.hash.derive(ctx, password, salt)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("argon2id %d %d %d %x %x", a.hash.memory, a.hash.rounds, a.hash.threads, salt, key), nil
}

// checkPassword compares a password with a text of hashPassword. If stored is empty, because there is no
// such account, it does the same work. Otherwise the time would tell who has an account.
func (a *App) checkPassword(ctx context.Context, password, stored string) (bool, error) {
	if stored == "" {
		_, err := a.hash.derive(ctx, password, make([]byte, 16))
		return false, err
	}
	var c hashCost
	var saltText, keyText string
	if _, err := fmt.Sscanf(stored, "argon2id %d %d %d %s %s", &c.memory, &c.rounds, &c.threads, &saltText, &keyText); err != nil {
		return false, fmt.Errorf("a stored password has the wrong form: %w", err)
	}
	salt, err := hex.DecodeString(saltText)
	if err != nil {
		return false, err
	}
	want, err := hex.DecodeString(keyText)
	if err != nil {
		return false, err
	}
	got, err := c.derive(ctx, password, salt)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1, err
}

// goodPassword asks for length and nothing else, as NIST SP 800-63B-4 does.
func goodPassword(p string) error {
	if utf8.RuneCountInString(p) < 15 {
		return wrongInput("The password needs at least 15 characters. Several words are easy to remember.")
	}
	if len(p) > 200 {
		return wrongInput("The password is too long.")
	}
	return nil
}
