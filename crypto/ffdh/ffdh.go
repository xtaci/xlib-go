// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ffdh implements RFC 7919 Finite Field Diffie-Hellman.
package ffdh

import (
	"crypto"
	"crypto/subtle"
	"errors"
	"io"
)

type Group interface {
	// GenerateKey generates a random PrivateKey.
	//
	// Most applications should use [crypto/rand.Reader] as rand. Note that the
	// returned key does not depend deterministically on the bytes read from rand,
	// and may change between calls and/or between versions.
	GenerateKey(rand io.Reader) (*PrivateKey, error)

	// NewPrivateKey checks that key is valid and returns a PrivateKey.
	//
	// Implementations should perform the appropriate, group-specific validation
	// of the provided key bytes.
	NewPrivateKey(key []byte) (*PrivateKey, error)

	// NewPublicKey checks that key is valid and returns a PublicKey.
	//
	// Implementations should perform the appropriate, group-specific validation
	// of the provided encoding.
	NewPublicKey(key []byte) (*PublicKey, error)

	// ffdh performs an FFDH exchange and returns the shared secret. It's exposed
	// as the PrivateKey.FFDH method.
	//
	// The private method also allow us to expand the FFDH interface with more
	// methods in the future without breaking backwards compatibility.
	ffdh(local *PrivateKey, remote *PublicKey) ([]byte, error)
}

// PublicKey is an FFDH public key, usually a peer's FFDH share sent over the wire.
//
// These keys can be parsed with [crypto/x509.ParsePKIXPublicKey] and encoded
// with [crypto/x509.MarshalPKIXPublicKey].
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

func (k *PublicKey) Group() Group {
	return k.group
}

// PrivateKey is an FFDH private key, usually kept secret.
//
// These keys can be parsed with [crypto/x509.ParsePKCS8PrivateKey] and encoded
// with [crypto/x509.MarshalPKCS8PrivateKey].
type PrivateKey struct {
	group Group
	priv  []byte
	pub   *PublicKey
}

// FFDH performs an FFDH exchange and returns the shared secret. The [PrivateKey]
// and [PublicKey] must use the same group.
func (k *PrivateKey) FFDH(remote *PublicKey) ([]byte, error) {
	if k.group != remote.group {
		return nil, errors.New("ffdh: private key and public key groups do not match")
	}
	return k.group.ffdh(k, remote)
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
