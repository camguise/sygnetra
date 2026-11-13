package identity

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
)

type ResourceType string

const (
	CA          ResourceType = "ca"
	Certificate ResourceType = "cert"
	Template    ResourceType = "tpl"
	User        ResourceType = "user"
)

func Generate(kind ResourceType) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return string(kind) + "_" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func Validate(id string, kind ResourceType) bool {
	prefix := string(kind) + "_"
	if !strings.HasPrefix(id, prefix) || len(id) != len(prefix)+22 {
		return false
	}
	encoded := id[len(prefix):]
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(decoded) == 16 && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}
