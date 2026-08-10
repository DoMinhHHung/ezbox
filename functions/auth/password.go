package auth

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

const (
	passwordSaltBytes = 16

	argon2Time    uint32 = 3
	argon2Memory  uint32 = 64 * 1024
	argon2Threads uint8  = 4
	argon2KeyLen  uint32 = 32

	bcryptCost = 12

	scryptN      = 32768
	scryptR      = 8
	scryptP      = 1
	scryptKeyLen = 32
)

func hashPassword(algorithm, password string) (string, error) {
	switch algorithm {
	case "argon2id":
		salt, err := randomSalt()
		if err != nil {
			return "", err
		}
		digest := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
		return fmt.Sprintf(
			"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
			argon2.Version,
			argon2Memory,
			argon2Time,
			argon2Threads,
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(digest),
		), nil

	case "bcrypt":
		if len([]byte(password)) > 72 {
			return "", &InputError{Reason: "bcrypt passwords must not exceed 72 bytes"}
		}
		digest, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
		if err != nil {
			return "", fmt.Errorf("bcrypt password: %w", err)
		}
		return string(digest), nil

	case "scrypt":
		salt, err := randomSalt()
		if err != nil {
			return "", err
		}
		digest, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptKeyLen)
		if err != nil {
			return "", fmt.Errorf("scrypt password: %w", err)
		}
		return fmt.Sprintf(
			"$scrypt$ln=15,r=%d,p=%d$%s$%s",
			scryptR,
			scryptP,
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(digest),
		), nil

	default:
		return "", fmt.Errorf("unsupported password hash algorithm %q", algorithm)
	}
}

func randomSalt() ([]byte, error) {
	salt := make([]byte, passwordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("read cryptographic randomness: %w", err)
	}
	return salt, nil
}
