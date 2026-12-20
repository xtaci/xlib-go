// Package ecdh implements Elliptic Curve Diffie-Hellman.
package ecdh

import (
	"crypto"
	"errors"
	"io"

	libcrypto "github.com/xtaci/xlib-go/crypto"
)

// Curve is a Diffie-Hellman group implemented over an elliptic curve.
type Curve interface {
	// GenerateKey generates a random PrivateKey.
	//
	// Most applications should use [crypto/rand.Reader] as rand. Note that the
	// returned key does not depend deterministically on the bytes read from rand,
	// and may change between calls and/or between versions.
	GenerateKey(rand io.Reader) (*PrivateKey, error)

	// NewPrivateKey checks that key is valid and returns a PrivateKey.
	//
	// Implementations perform curve-specific validation of the provided key
	// bytes.
	NewPrivateKey(key []byte) (*PrivateKey, error)

	// NewPublicKey checks that key is valid and returns a PublicKey.
	//
	// Implementations perform curve-specific validation of the provided
	// encoding.
	NewPublicKey(key []byte) (*PublicKey, error)

	// ecdh performs an ECDH exchange and returns the shared secret. It's exposed
	// as the PrivateKey.ECDH method.
	//
	// The private method also allows us to expand the ECDH interface with more
	// methods in the future without breaking backwards compatibility.
	ecdh(local *PrivateKey, remote *PublicKey) ([]byte, error)
}

// publicKey is the internal representation of a public key held by a Group
// implementation. It adapts the public key types of the supported backends
// [*crypto/ecdh.PublicKey], [*dh.PublicKey] and other types to what PublicKey needs:
// comparison via crypto.PublicKey and the group-specific Bytes encoding.
type publicKey interface {
	libcrypto.PublicKey
	Bytes() []byte
}

// PublicKey is an ECDH public key, usually a peer's ECDH share sent over the wire.
//
// The encoding of the key is specific to the curve.
type PublicKey struct {
	curve Curve
	pub   publicKey
}

// Bytes returns a copy of the encoding of the public key.
func (k *PublicKey) Bytes() []byte {
	return k.pub.Bytes()
}

// Equal returns whether x represents the same public key as k.
//
// Note that there can be equivalent public keys with different encodings which
// would return false from this check but behave the same way as inputs to ECDH.
//
// This check is performed in constant time as long as the key types and their
// curve match.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*PublicKey)
	if !ok {
		return false
	}
	if k.curve != xx.curve {
		return false
	}
	return k.pub.Equal(xx.pub)
}

func (k *PublicKey) Curve() Curve {
	return k.curve
}

// privateKey is the internal representation of a private key held by a Group
// implementation. It adapts the private key types of the supported backends
// [*crypto/ecdh.PrivateKey], [*dh.PrivateKey] and other types to what PrivateKey needs:
// comparison via crypto.PrivateKey and the group-specific Bytes encoding.
type privateKey interface {
	libcrypto.PrivateKey
	Bytes() []byte
}

// PrivateKey is an ECDH private key, usually kept secret.
//
// The encoding of the key is specific to the curve.
type PrivateKey struct {
	curve Curve
	priv  privateKey
	pub   *PublicKey
}

// ECDH performs an ECDH exchange and returns the shared secret. The [PrivateKey]
// and [PublicKey] must use the same curve.
func (k *PrivateKey) ECDH(remote *PublicKey) ([]byte, error) {
	if k.curve != remote.curve {
		return nil, errors.New("crypto/ecdh: private key and public key curves do not match")
	}
	return k.curve.ecdh(k, remote)
}

// Bytes returns a copy of the encoding of the private key.
func (k *PrivateKey) Bytes() []byte {
	return k.priv.Bytes()
}

// Equal returns whether x represents the same private key as k.
//
// Note that there can be equivalent private keys with different encodings which
// would return false from this check but behave the same way as inputs to [ECDH].
//
// This check is performed in constant time as long as the key types and their
// curve match.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(*PrivateKey)
	if !ok {
		return false
	}
	if k.curve != xx.curve {
		return false
	}
	return k.priv.Equal(xx.priv)
}

func (k *PrivateKey) Curve() Curve {
	return k.curve
}

func (k *PrivateKey) PublicKey() *PublicKey {
	return k.pub
}

// Public implements the implicit interface of all standard library private
// keys. See the docs of [crypto.PrivateKey].
func (k *PrivateKey) Public() crypto.PublicKey {
	return k.PublicKey()
}
