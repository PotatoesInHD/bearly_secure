package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength        = 128
	argon2Time       = 3
	argon2Threads    = 1
	argon2KeyLen     = 32
	argon2KiB        = 19 * 1024
	argon2SaltLen    = 16
	argon2Iterations = 2
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	argonSalt := make([]byte, argon2SaltLen)
	_, err := rand.Read(argonSalt)
	if err != nil {
		return "", fmt.Errorf("creating salt: %w", err)
	}
	argonIDKey := argon2.IDKey([]byte(password), argonSalt, argon2Time, argon2KiB, argon2Threads, argon2KeyLen)
	argonHashString := encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   argon2KiB,
		iterations:  argon2Iterations,
		parallelism: argon2Threads,
		salt:        argonSalt,
		derivedKey:  argonIDKey,
	})
	return argonHashString, nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if ok {
		candidateHash := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
	}
	given, ok := parseArgon2idHash(encodedHash)
	if !ok || given.version != argon2.Version {
		return false
	}
	expectedKey := argon2.IDKey([]byte(password), given.salt, argon2Time, given.memoryKiB, argon2Threads, argon2KeyLen)
	return subtle.ConstantTimeCompare(expectedKey, given.derivedKey) == 1
}

func NeedsRehash(hash string) bool {
	if len(hash) == sha256.Size*2 {
		return true
	}
	argon2hash, ok := parseArgon2idHash(hash)
	if !ok {
		return false
	}
	return argon2hash.version != argon2.Version ||
		argon2hash.iterations != argon2Iterations ||
		argon2hash.memoryKiB != argon2KiB ||
		argon2hash.parallelism != argon2Threads ||
		len(argon2hash.derivedKey) != argon2KeyLen
}
