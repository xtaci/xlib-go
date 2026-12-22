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
	x448ScalarBaseMult(publicKey, key)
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

// x448BasepointS and x448BasepointGS are the x-coordinates of the initial
// ladder points S and G-S, where G is the X448 base point (u = 5) and
// x(S) = -1.
var (
	x448BasepointS = [56]byte{
		0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}
	x448BasepointGS = [56]byte{
		0x20, 0x27, 0x9d, 0xc9, 0x7d, 0x19, 0xb1, 0xac,
		0xf8, 0xba, 0x69, 0x1c, 0xff, 0x33, 0xac, 0x23,
		0x51, 0x1b, 0xce, 0x3a, 0x64, 0x65, 0xbd, 0xf1,
		0x23, 0xf8, 0xc1, 0x84, 0x9d, 0x45, 0x54, 0x29,
		0x67, 0xb9, 0x81, 0x1c, 0x03, 0xd1, 0xcd, 0xda,
		0x7b, 0xeb, 0xff, 0x1a, 0x88, 0x03, 0xcf, 0x3a,
		0x42, 0x44, 0x32, 0x01, 0x25, 0xb7, 0xfa, 0xf0,
	}
)

// x448ScalarBaseMult sets dst to scalar times the X448 base point. It uses a
// precomputed table and a fixed-base ladder (Joye's right-to-left ladder as
// described in "How to precompute a ladder", SAC 2017).
func x448ScalarBaseMult(dst, scalar []byte) {
	var e [56]byte

	copy(e[:], scalar[:])
	e[0] &= 252
	e[55] |= 128

	// w[0] holds the table value for the current step. w[1], w[2] and w[3],
	// w[4] are the projective (x, z) coordinates of the two ladder points.
	var w [5]field.Element
	w[1].SetBytes(x448BasepointS[:])
	w[2].One()
	w[3].SetBytes(x448BasepointGS[:])
	w[4].One()

	const n = 448
	const h = 2
	swap := 1
	for s := 0; s < n-h; s++ {
		bit := int((e[(s+h)/8] >> uint((s+h)&7)) & 1)
		w[0].SetBytes(x448BasepointTable[s*56 : (s+1)*56])
		x448DiffAdd(&w, swap^bit)
		swap = bit
	}
	for range h {
		x448Double(&w[1], &w[2])
	}

	w[2].Invert(&w[2])
	w[1].Multiply(&w[1], &w[2])
	copy(dst, w[1].Bytes())
}

// x448DiffAdd performs a differential addition on the two projective points
// in w, swapping them first if b is 1. w[0] is the precomputed value
// (x(2^s G)+1)/(x(2^s G)-1) for the current step.
func x448DiffAdd(w *[5]field.Element, b int) {
	mu, x1, z1, x2, z2 := &w[0], &w[1], &w[2], &w[3], &w[4]

	x1.Swap(x2, b)
	z1.Swap(z2, b)

	var t field.Element
	t.Add(x1, z1)
	z1.Subtract(x1, z1)
	x1.Set(&t)

	z1.Multiply(z1, mu)

	t.Add(x1, z1)
	z1.Subtract(x1, z1)
	x1.Set(&t)

	x1.Square(x1)
	z1.Square(z1)
	x1.Multiply(x1, z2)
	z1.Multiply(z1, x2)
}

// x448Double replaces the projective point (x, z) with its double.
func x448Double(x, z *field.Element) {
	var t0, t1 field.Element

	t0.Add(x, z)
	t1.Subtract(x, z)
	x.Square(&t0)
	z.Square(&t1)

	t0.Subtract(x, z)
	t1.Mult32(&t0, 39082)
	t1.Add(&t1, z)
	x.Multiply(x, z)
	z.Multiply(&t0, &t1)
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
