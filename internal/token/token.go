// Package token mints and hashes service tokens. The plaintext is shown to the
// user exactly once at issue time; only the hash is ever persisted or compared,
// so a registry leak cannot yield a usable credential. Both the issuer and the
// authz gate hash through this one function so the formats can't drift.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// Prefix marks perch service tokens so they're recognisable in the wild (and so
// secret-scanners can flag a leak).
const Prefix = "perch_"

// New returns a fresh (secret, hash) pair. The secret is returned once; store
// only the hash.
func New() (secret, hash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("generate token: %w", err)
	}
	secret = Prefix + base64.RawURLEncoding.EncodeToString(b[:])
	return secret, Hash(secret), nil
}

// Hash returns the hex SHA-256 of a token secret. Comparisons are on this value.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ID returns a short random identifier for a token row.
func ID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
