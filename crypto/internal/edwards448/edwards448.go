// Copyright (c) 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"bytes"
	"errors"

	"github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

// Point represents a point on the edwards448 curve.
//
// This type works similarly to math/big.Int, and all arguments and receivers
// are allowed to alias.
//
// The zero value is NOT valid, and it may be used only as a receiver.
type Point struct {
	// Make the type not comparable (i.e. used with == or as a map key), as
	// equivalent points can be represented by different Go values.
	_ incomparable

	// The point is internally represented in extended coordinates (X, Y, Z, T)
	// where x = X/Z, y = Y/Z, and xy = T/Z per https://eprint.iacr.org/2008/522.
	x, y, z, t field.Element
}

type incomparable [0]func()

func checkInitialized(points ...*Point) {
	for _, p := range points {
		if p.x == (field.Element{}) && p.y == (field.Element{}) {
			panic("edwards448: use of uninitialized Point")
		}
	}
}

// identity is the point at infinity. It is the encoding of (0, 1).
var identity, _ = new(Point).SetBytes([]byte{
	1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0})

// NewIdentityPoint returns a new Point set to the identity.
func NewIdentityPoint() *Point {
	return new(Point).Set(identity)
}

// generator is the canonical curve basepoint, as specified in RFC 8032,
// Section 5.2.
var generator, _ = new(Point).SetBytes([]byte{
	0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98,
	0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
	0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a,
	0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
	0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b,
	0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
	0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69,
	0x00})

// NewGeneratorPoint returns a new Point set to the canonical generator.
func NewGeneratorPoint() *Point {
	return new(Point).Set(generator)
}

// Set sets v = u, and returns v.
func (v *Point) Set(u *Point) *Point {
	*v = *u
	return v
}

// d is the curve parameter in x^2 + y^2 = 1 + d*x^2*y^2. For edwards448,
// d = -39081 mod p.
var d, _ = new(field.Element).SetBytes([]byte{
	0x56, 0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
})

// Encoding.

// Bytes returns the canonical 57-byte encoding of v, according to RFC 8032,
// Section 5.2.2.
func (v *Point) Bytes() []byte {
	// This function is outlined to make the allocations inline in the caller
	// rather than happen on the heap.
	var buf [57]byte
	return v.bytes(&buf)
}

func (v *Point) bytes(buf *[57]byte) []byte {
	checkInitialized(v)

	var zInv, x, y field.Element
	zInv.Invert(&v.z)       // zInv = 1 / Z
	x.Multiply(&v.x, &zInv) // x = X / Z
	y.Multiply(&v.y, &zInv) // y = Y / Z

	out := copyFieldElement(buf, &y)
	out[56] = byte(x.IsNegative() << 7)
	return out
}

var feOne = new(field.Element).One()

// SetBytes sets v = x, where x is a 57-byte encoding of v. If x does not
// represent a valid point on the curve, SetBytes returns nil and an error and
// the receiver is unchanged. Otherwise, SetBytes returns v.
//
// The encoding is the little-endian encoding of the y-coordinate in the first
// 56 bytes, with the least significant bit of the x-coordinate in the most
// significant bit of the last byte. All other bits of the last byte must be
// zero, and the y-coordinate must be canonical (less than the field modulus).
func (v *Point) SetBytes(x []byte) (*Point, error) {
	if len(x) != 57 {
		return nil, errors.New("edwards448: invalid point encoding length")
	}
	if x[56]&0x7F != 0 {
		return nil, errors.New("edwards448: invalid point encoding")
	}

	y, err := new(field.Element).SetBytes(x[:56])
	if err != nil {
		return nil, errors.New("edwards448: invalid point encoding length")
	}
	if !bytes.Equal(y.Bytes(), x[:56]) {
		return nil, errors.New("edwards448: invalid point encoding")
	}

	// x^2 + y^2 = 1 + d*x^2*y^2
	// x^2 = (y^2 - 1) / (d*y^2 - 1)
	y2 := new(field.Element).Square(y)
	u := new(field.Element).Subtract(y2, feOne)
	vv := new(field.Element).Multiply(y2, d)
	vv = vv.Subtract(vv, feOne)

	// x = ±sqrt(u/v)
	xx, wasSquare := new(field.Element).SqrtRatio(u, vv)
	if wasSquare == 0 {
		return nil, errors.New("edwards448: invalid point encoding")
	}

	sign := int(x[56] >> 7)
	if xx.IsNegative() != sign {
		xx.Negate(xx)
	}
	if xx.Equal(new(field.Element)) == 1 && sign == 1 {
		// RFC 8032, Section 5.2.3: x = 0 with the sign bit set is invalid.
		return nil, errors.New("edwards448: invalid point encoding")
	}

	v.x.Set(xx)
	v.y.Set(y)
	v.z.One()
	v.t.Multiply(xx, y) // xy = T / Z

	return v, nil
}

func copyFieldElement(buf *[57]byte, v *field.Element) []byte {
	copy(buf[:], v.Bytes())
	return buf[:]
}

// Negation and negation-like operations.

// Negate sets v = -p, and returns v.
func (v *Point) Negate(p *Point) *Point {
	checkInitialized(p)
	v.x.Negate(&p.x)
	v.y.Set(&p.y)
	v.z.Set(&p.z)
	v.t.Negate(&p.t)
	return v
}

// Addition and subtraction.

// Add sets v = p + q, and returns v. The formula is complete and works for
// all pairs of valid input points, including p == q and either being the
// identity.
func (v *Point) Add(p, q *Point) *Point {
	checkInitialized(p, q)
	var A, B, C, D, E, F, G, H field.Element
	var r Point

	// For a = 1 (untwisted Edwards curve):
	//   A = X1*X2, B = Y1*Y2, C = d*T1*T2, D = Z1*Z2
	//   E = (X1+Y1)*(X2+Y2) - A - B = X1*Y2 + Y1*X2
	//   F = D - C, G = D + C, H = B - A
	//   X3 = E*F, Y3 = G*H, T3 = E*H, Z3 = F*G
	A.Multiply(&p.x, &q.x)
	B.Multiply(&p.y, &q.y)
	C.Multiply(&p.t, &q.t)
	C.Multiply(&C, d)
	D.Multiply(&p.z, &q.z)

	E.Add(&p.x, &p.y)
	F.Add(&q.x, &q.y)
	E.Multiply(&E, &F)
	E.Subtract(&E, &A)
	E.Subtract(&E, &B)

	F.Subtract(&D, &C)
	G.Add(&D, &C)
	H.Subtract(&B, &A)

	r.x.Multiply(&E, &F)
	r.y.Multiply(&G, &H)
	r.t.Multiply(&E, &H)
	r.z.Multiply(&F, &G)

	*v = r
	return v
}

// Subtract sets v = p - q, and returns v.
func (v *Point) Subtract(p, q *Point) *Point {
	checkInitialized(p, q)
	var negQ Point
	negQ.Negate(q)
	return v.Add(p, &negQ)
}

// double sets v = 2*p, and returns v. It is complete and works for all valid
// input points.
func (v *Point) double(p *Point) *Point {
	checkInitialized(p)
	var A, B, C, D, E, G, F, H field.Element
	var r Point

	// Doubling formula for untwisted Edwards curves (a = 1):
	//   A = X1^2, B = Y1^2, C = 2*Z1^2, D = A
	//   E = (X1+Y1)^2 - A - B
	//   G = D + B, F = G - C, H = D - B
	//   X3 = E*F, Y3 = G*H, T3 = E*H, Z3 = F*G
	A.Square(&p.x)
	B.Square(&p.y)
	C.Square(&p.z)
	C.Add(&C, &C)
	D.Set(&A)

	E.Add(&p.x, &p.y)
	E.Square(&E)
	E.Subtract(&E, &A)
	E.Subtract(&E, &B)

	G.Add(&D, &B)
	F.Subtract(&G, &C)
	H.Subtract(&D, &B)

	r.x.Multiply(&E, &F)
	r.y.Multiply(&G, &H)
	r.t.Multiply(&E, &H)
	r.z.Multiply(&F, &G)

	*v = r
	return v
}

// Equal returns 1 if v is equivalent to u, and 0 otherwise.
func (v *Point) Equal(u *Point) int {
	checkInitialized(v, u)

	var t1, t2, t3, t4 field.Element
	t1.Multiply(&v.x, &u.z)
	t2.Multiply(&u.x, &v.z)
	t3.Multiply(&v.y, &u.z)
	t4.Multiply(&u.y, &v.z)

	return t1.Equal(&t2) & t3.Equal(&t4)
}

// Constant-time operations

// selectFrom sets v to a if cond == 1 and to b if cond == 0, and returns v.
func (v *Point) selectFrom(a, b *Point, cond int) *Point {
	v.x.Select(&a.x, &b.x, cond)
	v.y.Select(&a.y, &b.y, cond)
	v.z.Select(&a.z, &b.z, cond)
	v.t.Select(&a.t, &b.t, cond)
	return v
}

// condNeg negates v if cond == 1 and leaves it unchanged if cond == 0, and
// returns v.
func (v *Point) condNeg(cond int) *Point {
	var nx, nt field.Element
	nx.Negate(&v.x)
	nt.Negate(&v.t)
	v.x.Select(&nx, &v.x, cond)
	v.t.Select(&nt, &v.t, cond)
	return v
}
