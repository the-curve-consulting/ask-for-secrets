// Package seal holds the one-off HPKE keypair used to receive a secret.
//
// Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM (RFC 9180, base mode).
// The browser page implements the matching Seal in internal/web/static/hpke.js.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	infoPrefix = "ask-for-secrets/v3|"
	codeLabel  = "ask-for-secrets/v3 code"
	linkLabel  = "ask-for-secrets/v3 link"
	encLen     = 32
)

// Key is an ephemeral receive key. The private half lives only in memory.
type Key struct {
	priv hpke.PrivateKey
}

func Generate() (*Key, error) {
	priv, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Key{priv: priv}, nil
}

// Public returns the raw 32-byte X25519 public key.
func (k *Key) Public() []byte { return k.priv.PublicKey().Bytes() }

// Open decrypts wire (enc || ciphertext) bound to the session id. It also
// returns the confirmation code, which is exported from the HPKE context and so
// is known only to whoever sealed this message and to the holder of the key.
func (k *Key) Open(sessionID string, wire []byte) (plain []byte, code string, err error) {
	if len(wire) <= encLen {
		return nil, "", errors.New("message too short")
	}
	r, err := hpke.NewRecipient(wire[:encLen], k.priv, hpke.HKDFSHA256(), hpke.AES256GCM(), Info(sessionID))
	if err != nil {
		return nil, "", err
	}
	if plain, err = r.Open(nil, wire[encLen:]); err != nil {
		return nil, "", err
	}
	exp, err := r.Export(codeLabel, 4)
	if err != nil {
		return nil, "", err
	}
	return plain, formatCode(exp), nil
}

// SealTo encrypts to a raw public key and returns the wire message and its
// confirmation code. Used by tests; the browser does this in production.
func SealTo(pub []byte, sessionID string, plaintext []byte) (wire []byte, code string, err error) {
	pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), Info(sessionID))
	if err != nil {
		return nil, "", err
	}
	ct, err := s.Seal(nil, plaintext)
	if err != nil {
		return nil, "", err
	}
	exp, err := s.Export(codeLabel, 4)
	if err != nil {
		return nil, "", err
	}
	return append(enc, ct...), formatCode(exp), nil
}

func Info(sessionID string) []byte { return []byte(infoPrefix + sessionID) }

// formatCode turns four exported bytes into the six-digit code shown by the page.
func formatCode(b []byte) string {
	s := fmt.Sprintf("%06d", binary.BigEndian.Uint32(b)%1000000)
	return s[:3] + "-" + s[3:]
}

// A request link carries one 128-bit value in its fragment. It is a hash of the
// helper's public key and a random salt, so the link commits to that key: the
// page recomputes the hash and refuses a description holding any other key.
// Knowing the link is therefore not enough to make the page encrypt to a
// different key. The session id and the key that protects the description are
// derived from the same value, and the relay, which never sees the fragment,
// can neither read nor replace the description.

// NewLink returns the link secret (base64url, 22 characters) for a public key,
// and the random salt that must travel in the description.
func NewLink(pub []byte) (secret, salt string) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return LinkSecret(pub, raw), base64.RawURLEncoding.EncodeToString(raw)
}

// LinkSecret is the first 16 bytes of SHA-256(label || public key || salt).
func LinkSecret(pub, salt []byte) string {
	h := sha256.New()
	h.Write([]byte(linkLabel))
	h.Write(pub)
	h.Write(salt)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// DeriveLink returns the session id and description key for a link secret.
func DeriveLink(secret string) (id string, metaKey []byte, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != 16 {
		return "", nil, fmt.Errorf("invalid link secret")
	}
	idBytes, err := hkdf.Key(sha256.New, raw, nil, "ask-for-secrets/v3 id", 16)
	if err != nil {
		return "", nil, err
	}
	metaKey, err = hkdf.Key(sha256.New, raw, nil, "ask-for-secrets/v3 meta", 32)
	return base64.RawURLEncoding.EncodeToString(idBytes), metaKey, err
}

// A share link carries 128 random bits in its fragment. The share's id on the
// relay and the key that seals its contents are both derived from them, so the
// relay can find the message but not read it.

// NewShare returns a fresh share secret (base64url, 22 characters).
func NewShare() string { return RandomID(16) }

// DeriveShare returns the share id and content key for a share secret.
func DeriveShare(secret string) (id string, key []byte, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != 16 {
		return "", nil, fmt.Errorf("invalid share secret")
	}
	idBytes, err := hkdf.Key(sha256.New, raw, nil, "ask-for-secrets/v3 share id", 16)
	if err != nil {
		return "", nil, err
	}
	key, err = hkdf.Key(sha256.New, raw, nil, "ask-for-secrets/v3 share key", 32)
	return base64.RawURLEncoding.EncodeToString(idBytes), key, err
}

// SealMeta encrypts the request description with AES-256-GCM, bound to the
// session id. Output is nonce || ciphertext. The plaintext (JSON) is padded
// with spaces to a multiple of 256 bytes.
func SealMeta(metaKey []byte, id string, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(metaKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	for len(plain)%256 != 0 {
		plain = append(plain, ' ')
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return gcm.Seal(nonce, nonce, plain, []byte(id)), nil
}

// RandomID returns n random bytes, base64url encoded without padding.
func RandomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
