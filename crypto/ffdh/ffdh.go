// Package ffdh implements finite field Diffie-Hellman key exchange.
package ffdh

import (
	"crypto"
	"errors"
	"io"

	"github.com/xtaci/xlib-go/crypto/internal/dh"
)

// Group is a finite field Diffie-Hellman group.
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

	// ffdh performs an FFDH exchange and returns the shared secret. It's exposed
	// as the PrivateKey.FFDH method.
	//
	// The private method also allows us to expand the FFDH interface with more
	// methods in the future without breaking backwards compatibility.
	ffdh(local *PrivateKey, remote *PublicKey) ([]byte, error)
}

// PublicKey is an FFDH public key, usually a peer's FFDH share sent over the
// wire.
//
// The encoding of the key is specific to the group.
type PublicKey struct {
	group Group
	pub   *dh.PublicKey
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

func (k *PublicKey) Group() Group {
	return k.group
}

// PrivateKey is an FFDH private key, usually kept secret.
//
// The encoding of the key is specific to the group.
type PrivateKey struct {
	group Group
	priv  *dh.PrivateKey
	pub   *PublicKey
}

// FFDH performs an FFDH exchange and returns the shared secret. The [PrivateKey]
// and [PublicKey] must use the same group.
func (k *PrivateKey) FFDH(remote *PublicKey) ([]byte, error) {
	if k.group != remote.group {
		return nil, errors.New("crypto/ffdh: private key and public key groups do not match")
	}
	return k.group.ffdh(k, remote)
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

func (k *PrivateKey) Group() Group {
	return k.group
}

func (k *PrivateKey) PublicKey() *PublicKey {
	return k.pub
}

// Public implements the implicit interface of all standard library private
// keys. See the docs of [crypto.PrivateKey].
func (k *PrivateKey) Public() crypto.PublicKey {
	return k.PublicKey()
}
