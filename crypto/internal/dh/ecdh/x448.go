// Package ecdh implements the X448 Diffie-Hellman group on top of the shared
// key types in [crypto/internal/dh].
package ecdh

import (
	"bytes"
	"errors"
	"io"

	"github.com/xtaci/xlib-go/crypto/internal/dh"
	"github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

var (
	x448PublicKeySize    = 56
	x448PrivateKeySize   = 56
	x448SharedSecretSize = 56
)

// X448 returns a [*X448Curve] which implements the X448 function over Curve448
// (RFC 7748, Section 5).
//
// Multiple invocations of this function will return the same value, so it can
// be used for equality checks and switch statements.
func X448() *X448Curve { return x448 }

var x448 = &X448Curve{}

// X448Curve is the X448 group. It implements [dh.Group].
type X448Curve struct{}

func (c *X448Curve) String() string {
	return "X448"
}

func (c *X448Curve) GenerateKey(r io.Reader) (*dh.PrivateKey, error) {
	key := make([]byte, x448PrivateKeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return c.NewPrivateKey(key)
}

func (c *X448Curve) NewPrivateKey(key []byte) (*dh.PrivateKey, error) {
	if len(key) != x448PrivateKeySize {
		return nil, errors.New("crypto/internal/dh/ecdh: invalid private key size")
	}
	publicKey := make([]byte, x448PublicKeySize)
	x448Basepoint := [56]byte{5}
	x448ScalarMult(publicKey, key, x448Basepoint[:])
	// We don't check for the all-zero public key here because the scalar is
	// never zero because of clamping, and the basepoint is not the identity in
	// the prime-order subgroup(s).
	return dh.NewPrivateKey(
		c,
		bytes.Clone(key),
		dh.NewPublicKey(
			c,
			publicKey,
		),
	), nil
}

func (c *X448Curve) NewPublicKey(key []byte) (*dh.PublicKey, error) {
	if len(key) != x448PublicKeySize {
		return nil, errors.New("crypto/internal/dh/ecdh: invalid public key")
	}
	return dh.NewPublicKey(
		c,
		bytes.Clone(key),
	), nil
}

func (c *X448Curve) DH(local *dh.PrivateKey, remote *dh.PublicKey) ([]byte, error) {
	out := make([]byte, x448SharedSecretSize)
	x448ScalarMult(out, local.Bytes(), remote.Bytes())
	if isZero(out) {
		return nil, errors.New("crypto/internal/dh/ecdh: bad X448 remote ECDH input: low order point")
	}
	return out, nil
}

func x448ScalarMult(dst, scalar, point []byte) {
	var e [56]byte

	copy(e[:], scalar[:])
	e[0] &= 252
	e[55] |= 128

	var x1, x2, z2, x3, z3, tmp0, tmp1 field.Element
	x1.SetBytes(point[:])
	x2.One()
	x3.Set(&x1)
	z3.One()

	swap := 0
	for pos := 447; pos >= 0; pos-- {
		b := e[pos/8] >> uint(pos&7)
		b &= 1
		swap ^= int(b)
		x2.Swap(&x3, swap)
		z2.Swap(&z3, swap)
		swap = int(b)

		tmp0.Subtract(&x3, &z3)
		tmp1.Subtract(&x2, &z2)
		x2.Add(&x2, &z2)
		z2.Add(&x3, &z3)
		z3.Multiply(&tmp0, &x2)
		z2.Multiply(&z2, &tmp1)
		tmp0.Square(&tmp1)
		tmp1.Square(&x2)
		x3.Add(&z3, &z2)
		z2.Subtract(&z3, &z2)
		x2.Multiply(&tmp1, &tmp0)
		tmp1.Subtract(&tmp1, &tmp0)
		z2.Square(&z2)

		z3.Mult32(&tmp1, 39082)
		x3.Square(&x3)
		tmp0.Add(&tmp0, &z3)
		z3.Multiply(&x1, &z2)
		z2.Multiply(&tmp1, &tmp0)
	}

	x2.Swap(&x3, swap)
	z2.Swap(&z3, swap)

	z2.Invert(&z2)
	x2.Multiply(&x2, &z2)
	copy(dst[:], x2.Bytes())
}

// isZero reports whether x is all zeroes in constant time.
func isZero(x []byte) bool {
	var acc byte
	for _, b := range x {
		acc |= b
	}
	return acc == 0
}
