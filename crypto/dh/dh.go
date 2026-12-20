// Package dh implements Diffie-Hellman key exchange.
package dh

import (
	"crypto"
	"errors"
	"io"

	libcrypto "github.com/xtaci/xlib-go/crypto"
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

	// dh performs a Diffie-Hellman exchange and returns the shared secret. It's
	// exposed as the PrivateKey.DH method.
	//
	// The private method also allows us to expand the Group interface with more
	// methods in the future without breaking backwards compatibility.
	dh(local *PrivateKey, remote *PublicKey) ([]byte, error)
}

// publicKey is the internal representation of a public key held by a Group
// implementation. It adapts the public key types of the supported backends
// [*crypto/ecdh.PublicKey], [*dh.PublicKey] and other types to what PublicKey needs:
// comparison via crypto.PublicKey and the group-specific Bytes encoding.
type publicKey interface {
	libcrypto.PublicKey
	Bytes() []byte
}

// PublicKey is a Diffie-Hellman public key, usually a peer's share sent over
// the wire.
//
// The encoding of the key is specific to the group.
type PublicKey struct {
	group Group
	pub   publicKey
}

// Bytes returns a copy of the encoding of the public key.
func (k *PublicKey) Bytes() []byte {
	return k.pub.Bytes()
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
	return k.pub.Equal(xx.pub)
}

// Group returns the group this key belongs to.
func (k *PublicKey) Group() Group {
	return k.group
}

// privateKey is the internal representation of a private key held by a Group
// implementation. It adapts the private key types of the supported backends
// [*crypto/ecdh.PrivateKey], [*dh.PrivateKey] and other types to what PrivateKey needs:
// comparison via crypto.PrivateKey and the group-specific Bytes encoding.
type privateKey interface {
	libcrypto.PrivateKey
	Bytes() []byte
}

// PrivateKey is a Diffie-Hellman private key, usually kept secret.
//
// The encoding of the key is specific to the group.
type PrivateKey struct {
	group Group
	priv  privateKey
	pub   *PublicKey
}

// DH performs a Diffie-Hellman exchange and returns the shared secret. The
// [PrivateKey] and [PublicKey] must use the same group.
func (k *PrivateKey) DH(remote *PublicKey) ([]byte, error) {
	if k.group != remote.group {
		return nil, errors.New("crypto/dh: private key and public key groups do not match")
	}
	return k.group.dh(k, remote)
}

// Bytes returns a copy of the encoding of the private key.
func (k *PrivateKey) Bytes() []byte {
	return k.priv.Bytes()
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
	return k.priv.Equal(xx.priv)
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
