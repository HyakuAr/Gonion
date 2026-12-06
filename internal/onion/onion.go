// Package onion recognises and validates Tor v3 onion addresses.
//
// A v3 address is base32(PUBKEY | CHECKSUM | VERSION) + ".onion", where
// PUBKEY is a 32-byte ed25519 key, VERSION is 0x03, and CHECKSUM is the
// first two bytes of SHA3-256(".onion checksum" | PUBKEY | VERSION)
// (rend-spec-v3). Checking it catches typos and obsolete v2 addresses
// before anything is sent over the network.
package onion

import (
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"strings"
)

const (
	addrLen    = 56
	keyLen     = 32
	versionV3  = 0x03
	checksumID = ".onion checksum"
)

// IsOnion reports whether host is under the .onion TLD.
func IsOnion(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h == "onion" || strings.HasSuffix(h, ".onion")
}

// Validate checks that host is a well-formed v3 onion address, optionally
// with subdomains (e.g. "www.<56 chars>.onion").
func Validate(host string) error {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	labels := strings.Split(h, ".")
	if len(labels) < 2 || labels[len(labels)-1] != "onion" {
		return errors.New("not a .onion address")
	}
	id := labels[len(labels)-2]
	if len(id) == 16 {
		return errors.New("v2 onion addresses (16 characters) have not worked since 2021")
	}
	if len(id) != addrLen {
		return errors.New("onion address must be 56 characters before .onion")
	}
	raw, err := base32.StdEncoding.DecodeString(strings.ToUpper(id))
	if err != nil || len(raw) != keyLen+3 {
		return errors.New("onion address contains invalid characters")
	}
	pub, sum, ver := raw[:keyLen], raw[keyLen:keyLen+2], raw[keyLen+2]
	if ver != versionV3 {
		return errors.New("unsupported onion address version")
	}
	if want := Checksum(pub); sum[0] != want[0] || sum[1] != want[1] {
		return errors.New("onion address checksum is wrong (typo?)")
	}
	return nil
}

// Checksum returns the 2-byte v3 address checksum for an ed25519 key.
func Checksum(pub []byte) [2]byte {
	h := sha3.New256()
	h.Write([]byte(checksumID))
	h.Write(pub)
	h.Write([]byte{versionV3})
	var out [2]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Encode builds the v3 address for an ed25519 public key (used by tests).
func Encode(pub []byte) string {
	sum := Checksum(pub)
	raw := append(append(append([]byte{}, pub...), sum[:]...), versionV3)
	return strings.ToLower(base32.StdEncoding.EncodeToString(raw)) + ".onion"
}
