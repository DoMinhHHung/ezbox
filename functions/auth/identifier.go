package auth

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
)

func generateIdentifier(strategy string) (string, error) {
	switch strategy {
	case "uuidv7":
		id, err := uuid.NewV7FromReader(rand.Reader)
		if err != nil {
			return "", fmt.Errorf("generate UUIDv7: %w", err)
		}
		return id.String(), nil

	case "uuidv4":
		id, err := uuid.NewRandomFromReader(rand.Reader)
		if err != nil {
			return "", fmt.Errorf("generate UUIDv4: %w", err)
		}
		return id.String(), nil

	case "ulid":
		id, err := ulid.New(ulid.Timestamp(time.Now()), rand.Reader)
		if err != nil {
			return "", fmt.Errorf("generate ULID: %w", err)
		}
		return id.String(), nil

	default:
		return "", fmt.Errorf("unsupported ID generation strategy %q", strategy)
	}
}
