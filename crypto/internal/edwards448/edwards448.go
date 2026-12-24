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

// projP1xP1 is a point in completed coordinates (X:Y:Z:T), which are the
// result of an addition or a doubling before the final multiplications.
// With E, F, G and H as in [Point.Add], X = E, Y = H, Z = G and T = F.
type projP1xP1 struct {
	X, Y, Z, T field.Element
}

type projP2 struct {
	X, Y, Z field.Element
}

// projCached is a point to be added, with Td = T * d.
type projCached struct {
	X, Y, Z, Td field.Element
}

// affineCached is a projCached with Z = 1.
type affineCached struct {
	X, Y, Td field.Element
}

func checkInitialized(points ...*Point) {
	for _, p := range points {
		if p.x == (field.Element{}) && p.y == (field.Element{}) {
			panic("edwards448: use of uninitialized Point")
		}
	}
}

// Constructors.

func (v *projP2) Zero() *projP2 {
	v.X.Zero()
	v.Y.One()
	v.Z.One()
	return v
}

func (v *projCached) Zero() *projCached {
	v.X.Zero()
	v.Y.One()
	v.Z.One()
	v.Td.Zero()
	return v
}

func (v *affineCached) Zero() *affineCached {
	v.X.Zero()
	v.Y.One()
	v.Td.Zero()
	return v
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

// Conversions.

func (v *projP2) FromP1xP1(p *projP1xP1) *projP2 {
	v.X.Multiply(&p.X, &p.T)
	v.Y.Multiply(&p.Y, &p.Z)
	v.Z.Multiply(&p.Z, &p.T)
	return v
}

func (v *projP2) FromP3(p *Point) *projP2 {
	v.X.Set(&p.x)
	v.Y.Set(&p.y)
	v.Z.Set(&p.z)
	return v
}

func (v *Point) fromP1xP1(p *projP1xP1) *Point {
	v.x.Multiply(&p.X, &p.T)
	v.y.Multiply(&p.Y, &p.Z)
	v.z.Multiply(&p.Z, &p.T)
	v.t.Multiply(&p.X, &p.Y)
	return v
}

func (v *Point) fromP2(p *projP2) *Point {
	v.x.Multiply(&p.X, &p.Z)
	v.y.Multiply(&p.Y, &p.Z)
	v.z.Square(&p.Z)
	v.t.Multiply(&p.X, &p.Y)
	return v
}

func (v *projCached) FromP3(p *Point) *projCached {
	v.X.Set(&p.x)
	v.Y.Set(&p.y)
	v.Z.Set(&p.z)
	v.Td.Multiply(&p.t, d)
	return v
}

// fromP3 sets v to p, where invZ = 1 / Z.
func (v *affineCached) fromP3(p *Point, invZ *field.Element) *affineCached {
	v.X.Multiply(&p.x, invZ)
	v.Y.Multiply(&p.y, invZ)
	v.Td.Multiply(&v.X, &v.Y)
	v.Td.Multiply(&v.Td, d)
	return v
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

// (Re)addition and subtraction.

// Add sets v = p + q, and returns v. The formula is complete and works for
// all pairs of valid input points, including p == q and either being the
// identity.
//
// For a = 1 (untwisted Edwards curve):
//
//	A = X1*X2, B = Y1*Y2, C = d*T1*T2, D = Z1*Z2
//	E = (X1+Y1)*(X2+Y2) - A - B = X1*Y2 + Y1*X2
//	F = D - C, G = D + C, H = B - A
//	X3 = E*F, Y3 = G*H, T3 = E*H, Z3 = F*G
func (v *Point) Add(p, q *Point) *Point {
	checkInitialized(p, q)
	qCached := new(projCached).FromP3(q)
	result := new(projP1xP1).Add(p, qCached)
	return v.fromP1xP1(result)
}

// Subtract sets v = p - q, and returns v.
func (v *Point) Subtract(p, q *Point) *Point {
	checkInitialized(p, q)
	qCached := new(projCached).FromP3(q)
	result := new(projP1xP1).Sub(p, qCached)
	return v.fromP1xP1(result)
}

func (v *projP1xP1) Add(p *Point, q *projCached) *projP1xP1 {
	var ZZ field.Element
	ZZ.Multiply(&p.z, &q.Z)
	return v.add(p, &q.X, &q.Y, &q.Td, &ZZ)
}

func (v *projP1xP1) Sub(p *Point, q *projCached) *projP1xP1 {
	var ZZ field.Element
	ZZ.Multiply(&p.z, &q.Z)
	return v.sub(p, &q.X, &q.Y, &q.Td, &ZZ)
}

func (v *projP1xP1) AddAffine(p *Point, q *affineCached) *projP1xP1 {
	return v.add(p, &q.X, &q.Y, &q.Td, &p.z)
}

func (v *projP1xP1) SubAffine(p *Point, q *affineCached) *projP1xP1 {
	return v.sub(p, &q.X, &q.Y, &q.Td, &p.z)
}

func (v *projP1xP1) add(p *Point, X, Y, Td, ZZ *field.Element) *projP1xP1 {
	var XX, YY, TTd, XplusY field.Element

	XX.Multiply(&p.x, X)
	YY.Multiply(&p.y, Y)
	TTd.Multiply(&p.t, Td)

	XplusY.Add(&p.x, &p.y)
	v.X.Add(X, Y)
	v.X.Multiply(&v.X, &XplusY)
	v.X.Subtract(&v.X, &XX)
	v.X.Subtract(&v.X, &YY)

	v.Y.Subtract(&YY, &XX)
	v.Z.Add(ZZ, &TTd)
	v.T.Subtract(ZZ, &TTd)
	return v
}

// sub is like add, but with X and Td negated.
func (v *projP1xP1) sub(p *Point, X, Y, Td, ZZ *field.Element) *projP1xP1 {
	var XX, YY, TTd, XplusY field.Element

	XX.Multiply(&p.x, X)
	YY.Multiply(&p.y, Y)
	TTd.Multiply(&p.t, Td)

	XplusY.Add(&p.x, &p.y)
	v.X.Subtract(Y, X)
	v.X.Multiply(&v.X, &XplusY)
	v.X.Add(&v.X, &XX)
	v.X.Subtract(&v.X, &YY)

	v.Y.Add(&YY, &XX)
	v.Z.Subtract(ZZ, &TTd)
	v.T.Add(ZZ, &TTd)
	return v
}

// Doubling.

// Double sets v = 2 * p. It is complete and works for all valid input points.
//
// For a = 1 (untwisted Edwards curve):
//
//	A = X1^2, B = Y1^2, C = 2*Z1^2
//	E = (X1+Y1)^2 - A - B, G = A + B, F = G - C, H = A - B
func (v *projP1xP1) Double(p *projP2) *projP1xP1 {
	var XX, YY, ZZ2 field.Element

	XX.Square(&p.X)
	YY.Square(&p.Y)
	ZZ2.Square(&p.Z)
	ZZ2.Add(&ZZ2, &ZZ2)

	v.X.Add(&p.X, &p.Y)
	v.X.Square(&v.X)

	v.Z.Add(&XX, &YY)
	v.X.Subtract(&v.X, &v.Z)
	v.T.Subtract(&v.Z, &ZZ2)
	v.Y.Subtract(&XX, &YY)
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

// Select sets v to a if cond == 1 and to b if cond == 0.
func (v *projCached) Select(a, b *projCached, cond int) *projCached {
	v.X.Select(&a.X, &b.X, cond)
	v.Y.Select(&a.Y, &b.Y, cond)
	v.Z.Select(&a.Z, &b.Z, cond)
	v.Td.Select(&a.Td, &b.Td, cond)
	return v
}

// Select sets v to a if cond == 1 and to b if cond == 0.
func (v *affineCached) Select(a, b *affineCached, cond int) *affineCached {
	v.X.Select(&a.X, &b.X, cond)
	v.Y.Select(&a.Y, &b.Y, cond)
	v.Td.Select(&a.Td, &b.Td, cond)
	return v
}

// CondNeg negates v if cond == 1 and leaves it unchanged if cond == 0.
func (v *projCached) CondNeg(cond int) *projCached {
	var neg field.Element
	v.X.Select(neg.Negate(&v.X), &v.X, cond)
	v.Td.Select(neg.Negate(&v.Td), &v.Td, cond)
	return v
}

// CondNeg negates v if cond == 1 and leaves it unchanged if cond == 0.
func (v *affineCached) CondNeg(cond int) *affineCached {
	var neg field.Element
	v.X.Select(neg.Negate(&v.X), &v.X, cond)
	v.Td.Select(neg.Negate(&v.Td), &v.Td, cond)
	return v
}
