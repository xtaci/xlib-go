// Package dh implements Diffie-Hellman key exchange over elliptic curves and
// finite field groups. It provides the shared key types used by the public
// Diffie-Hellman packages.
package dh

import (
	"crypto"
	"crypto/subtle"
	"errors"
	"io"
)

// Group is a Diffie-Hellman group, either an elliptic curve or a finite field
// group.
type Group interface {
	// GenerateKey generates a random PrivateKey.
	//
	// Most applications should use [crypto/rand.Reader] as rand. Note that the
	// returned key does not depend deterministically on the bytes read from rand,
	// and may change between calls and/or between versions.
	GenerateKey(rand io.Reader) (*PrivateKey, error)

	// NewPrivateKey checks that key is valid and returns a PrivateKey.
	//
	// Implementations perform group-specific validation of the provided key
	// bytes.
	NewPrivateKey(key []byte) (*PrivateKey, error)

	// NewPublicKey checks that key is valid and returns a PublicKey.
	//
	// Implementations perform group-specific validation of the provided
	// encoding.
	NewPublicKey(key []byte) (*PublicKey, error)

	// DH performs a Diffie-Hellman exchange between local and remote and
	// returns the shared secret. The two keys must use the same group.
	//
	// It is called by [PrivateKey.DH], which checks that the groups match.
	DH(local *PrivateKey, remote *PublicKey) ([]byte, error)
}

// PublicKey is a Diffie-Hellman public key, usually a peer's share sent over
// the wire.
//
// The encoding of the key is specific to the group.
type PublicKey struct {
	group Group
	pub   []byte
}

// Bytes returns a copy of the encoding of the public key.
func (k *PublicKey) Bytes() []byte {
	// Copy the public key to a fixed size buffer that can get allocated on the
	// caller's stack after inlining.
	var buf [1024]byte
	return append(buf[:0], k.pub...)
}

// Equal returns whether x represents the same public key as k.
//
// This check is performed in constant time as long as the key types and their
// group match.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*PublicKey)
	if !ok {
		return false
	}
	if k.group != xx.group {
		return false
	}
	return subtle.ConstantTimeCompare(k.pub, xx.pub) == 1
}

// Group returns the group this key belongs to.
func (k *PublicKey) Group() Group {
	return k.group
}

// NewPublicKey returns a PublicKey in group with the given encoding. It does
// not validate pub; callers should have done so already, typically by calling
// the group's NewPublicKey method.
func NewPublicKey(group Group, pub []byte) *PublicKey {
	return &PublicKey{
		group: group,
		pub:   pub,
	}
}

// PrivateKey is a Diffie-Hellman private key, usually kept secret.
//
// The encoding of the key is specific to the group.
type PrivateKey struct {
	group Group
	priv  []byte
	pub   *PublicKey
}

// DH performs a Diffie-Hellman exchange and returns the shared secret. The
// [PrivateKey] and [PublicKey] must use the same group.
func (k *PrivateKey) DH(remote *PublicKey) ([]byte, error) {
	if k.group != remote.group {
		return nil, errors.New("dh: private key and public key groups do not match")
	}
	return k.group.DH(k, remote)
}

// Bytes returns a copy of the encoding of the private key.
func (k *PrivateKey) Bytes() []byte {
	// Copy the private key to a fixed size buffer that can get allocated on the
	// caller's stack after inlining.
	var buf [1024]byte
	return append(buf[:0], k.priv...)
}

// Equal returns whether x represents the same private key as k.
//
// This check is performed in constant time as long as the key types and their
// group match.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(*PrivateKey)
	if !ok {
		return false
	}
	if k.group != xx.group {
		return false
	}
	return subtle.ConstantTimeCompare(k.priv, xx.priv) == 1
}

// Group returns the group this key belongs to.
func (k *PrivateKey) Group() Group {
	return k.group
}

// PublicKey returns the public key corresponding to k.
func (k *PrivateKey) PublicKey() *PublicKey {
	return k.pub
}

// Public implements the implicit interface of all standard library private
// keys. See the docs of [crypto.PrivateKey].
func (k *PrivateKey) Public() crypto.PublicKey {
	return k.PublicKey()
}

// NewPrivateKey returns a PrivateKey in group with the given encoding and
// public key. It does not validate priv; callers should have done so already,
// typically by calling the group's NewPrivateKey method.
func NewPrivateKey(group Group, priv []byte, pub *PublicKey) *PrivateKey {
	return &PrivateKey{
		group: group,
		priv:  priv,
		pub:   pub,
	}
}
