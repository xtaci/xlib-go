// Copyright (c) 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package field implements fast arithmetic modulo 2^448-2^224-1.
package field

import (
	"crypto/subtle"
	"errors"
	"math/bits"
)

// Element represents an element of the field GF(2^448-2^224-1). Note that this
// is not a cryptographically secure group, and should only be used to interact
// with edwards448.Point coordinates.
//
// This type works similarly to math/big.Int, and all arguments and receivers
// are allowed to alias.
//
// The zero value is a valid zero element.
type Element struct {
	// An element t represents the integer
	//     t.l0 + t.l1*2^56 + t.l2*2^112 + t.l3*2^168 + t.l4*2^224
	//   + t.l5*2^280 + t.l6*2^336 + t.l7*2^392
	//
	// Between operations, all limbs are expected to be lower than 2^57.
	l0 uint64
	l1 uint64
	l2 uint64
	l3 uint64
	l4 uint64
	l5 uint64
	l6 uint64
	l7 uint64
}

const maskLow56Bits uint64 = (1 << 56) - 1

var feZero = &Element{0, 0, 0, 0, 0, 0, 0, 0}

// Zero sets v = 0, and returns v.
func (v *Element) Zero() *Element {
	*v = *feZero
	return v
}

var feOne = &Element{1, 0, 0, 0, 0, 0, 0, 0}

// One sets v = 1, and returns v.
func (v *Element) One() *Element {
	*v = *feOne
	return v
}

// reduce reduces v modulo 2^448 - 2^224 - 1 and returns it.
func (v *Element) reduce() *Element {
	v.carryPropagate()

	// After the light reduction we now have a field element representation
	// v < 2^448 + 2^232 + 2^8, but need v < 2^448 - 2^224 - 1.

	// If v >= 2^448 - 2^224 - 1, then v + 2^224 + 1 >= 2^448, which would
	// overflow 2^448 - 1, generating a carry. That is, c will be 0 if
	// v < 2^448 - 2^224 - 1, and 1 otherwise.
	c := (v.l0 + 1) >> 56
	c = (v.l1 + c) >> 56
	c = (v.l2 + c) >> 56
	c = (v.l3 + c) >> 56
	c = (v.l4 + c + 1) >> 56
	c = (v.l5 + c) >> 56
	c = (v.l6 + c) >> 56
	c = (v.l7 + c) >> 56

	// If v < 2^448 - 2^224 - 1 and c = 0, this will be a no-op. Otherwise,
	// it's effectively applying the reduction identity to the carry.
	v.l0 += c
	v.l4 += c

	v.l1 += v.l0 >> 56
	v.l0 &= maskLow56Bits
	v.l2 += v.l1 >> 56
	v.l1 &= maskLow56Bits
	v.l3 += v.l2 >> 56
	v.l2 &= maskLow56Bits
	v.l4 += v.l3 >> 56
	v.l3 &= maskLow56Bits
	v.l5 += v.l4 >> 56
	v.l4 &= maskLow56Bits
	v.l6 += v.l5 >> 56
	v.l5 &= maskLow56Bits
	v.l7 += v.l6 >> 56
	v.l6 &= maskLow56Bits
	// no additional carry
	v.l7 &= maskLow56Bits

	return v
}

// Add sets v = a + b, and returns v.
func (v *Element) Add(a, b *Element) *Element {
	v.l0 = a.l0 + b.l0
	v.l1 = a.l1 + b.l1
	v.l2 = a.l2 + b.l2
	v.l3 = a.l3 + b.l3
	v.l4 = a.l4 + b.l4
	v.l5 = a.l5 + b.l5
	v.l6 = a.l6 + b.l6
	v.l7 = a.l7 + b.l7
	return v.carryPropagate()
}

// Subtract sets v = a - b, and returns v.
func (v *Element) Subtract(a, b *Element) *Element {
	// We first add 2 * p, to guarantee the subtraction won't underflow, and
	// then subtract b.
	v.l0 = (a.l0 + 2*0xFF_FFFF_FFFF_FFFF) - b.l0
	v.l1 = (a.l1 + 2*0xFF_FFFF_FFFF_FFFF) - b.l1
	v.l2 = (a.l2 + 2*0xFF_FFFF_FFFF_FFFF) - b.l2
	v.l3 = (a.l3 + 2*0xFF_FFFF_FFFF_FFFF) - b.l3
	v.l4 = (a.l4 + 2*0xFF_FFFF_FFFF_FFFE) - b.l4
	v.l5 = (a.l5 + 2*0xFF_FFFF_FFFF_FFFF) - b.l5
	v.l6 = (a.l6 + 2*0xFF_FFFF_FFFF_FFFF) - b.l6
	v.l7 = (a.l7 + 2*0xFF_FFFF_FFFF_FFFF) - b.l7
	return v.carryPropagate()
}

// Negate sets v = -a, and returns v.
func (v *Element) Negate(a *Element) *Element {
	return v.Subtract(feZero, a)
}

// Invert sets v = 1/z mod p, and returns v.
//
// If z == 0, Invert returns v = 0.
func (v *Element) Invert(z *Element) *Element {
	// Inversion is implemented as exponentiation with exponent p − 2, where
	// p = 2^448 - 2^224 - 1, so p - 2 = 2^448 - 2^224 - 3.
	//
	// We compute z^((p-3)/4) = z^(2^446 - 2^222 - 1), then square twice and
	// multiply by z to reach z^(p-2).
	var x Element
	x.Power446(z)
	x.Square(&x)             // z^(2^447 - 2^223 - 2)
	x.Square(&x)             // z^(2^448 - 2^224 - 4)
	return v.Multiply(&x, z) // z^(2^448 - 2^224 - 3)
}

// Power446 sets v = z^((p-3)/4) mod p, and returns v.
// (p-3)/4 is 2^446 - 2^222 - 1.
func (v *Element) Power446(z *Element) *Element {
	var z1, z2, z3, z6, z9, z18, z37, z111, z222, z223 Element

	z1.Square(z)          // 2^1
	z2.Square(&z1)        // 2^2
	z3.Multiply(z, &z1)   // z^3
	z3.Multiply(&z3, &z2) // 2^3 - 1

	z6.Square(&z3)        // 2*(2^3 - 1)
	z6.Square(&z6)        // 4*(2^3 - 1)
	z6.Square(&z6)        // 8*(2^3 - 1)
	z6.Multiply(&z6, &z3) // 2^6 - 1

	z9.Square(&z6)
	z9.Square(&z9)
	z9.Square(&z9)
	z9.Multiply(&z9, &z3) // 2^9 - 1

	z18.Square(&z9)
	for i := 1; i < 9; i++ {
		z18.Square(&z18)
	}
	z18.Multiply(&z18, &z9) // 2^18 - 1

	z37.Square(&z18)
	for i := 1; i < 18; i++ {
		z37.Square(&z37)
	}
	z37.Multiply(&z37, &z18)
	z37.Square(&z37)
	z37.Multiply(&z37, z) // 2^37 - 1

	z111.Square(&z37)
	for i := 1; i < 37; i++ {
		z111.Square(&z111)
	}
	z111.Multiply(&z111, &z37)
	for range 37 {
		z111.Square(&z111)
	}
	z111.Multiply(&z111, &z37) // 2^111 - 1

	z222.Square(&z111)
	for i := 1; i < 111; i++ {
		z222.Square(&z222)
	}
	z222.Multiply(&z222, &z111) // 2^222 - 1

	z223.Square(&z222)
	z223.Multiply(&z223, z) // 2^223 - 1

	var x Element
	x.Square(&z223)
	for i := 1; i < 223; i++ {
		x.Square(&x)
	}
	v.Multiply(&x, &z222) // 2^446 - 2^222 - 1

	return v
}

// Set sets v = a, and returns v.
func (v *Element) Set(a *Element) *Element {
	*v = *a
	return v
}

// SetBytes sets v to x, where x is a 56-byte little-endian encoding. If x is
// not of the right length, SetBytes returns nil and an error, and the
// receiver is unchanged.
func (v *Element) SetBytes(x []byte) (*Element, error) {
	if len(x) != 56 {
		return nil, errors.New("edwards448: invalid field element input size")
	}

	// Bits 0:56 (bytes 0:6, shift 0, mask 56).
	v.l0 = uint64(x[0]) | uint64(x[1])<<8 | uint64(x[2])<<16 | uint64(x[3])<<24 |
		uint64(x[4])<<32 | uint64(x[5])<<40 | uint64(x[6])<<48

	// Bits 56:112 (bytes 7:13, shift 0, mask 56).
	v.l1 = uint64(x[7]) | uint64(x[8])<<8 | uint64(x[9])<<16 | uint64(x[10])<<24 |
		uint64(x[11])<<32 | uint64(x[12])<<40 | uint64(x[13])<<48

	// Bits 112:168 (bytes 14:20, shift 0, mask 56).
	v.l2 = uint64(x[14]) | uint64(x[15])<<8 | uint64(x[16])<<16 | uint64(x[17])<<24 |
		uint64(x[18])<<32 | uint64(x[19])<<40 | uint64(x[20])<<48

	// Bits 168:224 (bytes 21:27, shift 0, mask 56).
	v.l3 = uint64(x[21]) | uint64(x[22])<<8 | uint64(x[23])<<16 | uint64(x[24])<<24 |
		uint64(x[25])<<32 | uint64(x[26])<<40 | uint64(x[27])<<48

	// Bits 224:280 (bytes 28:34, shift 0, mask 56).
	v.l4 = uint64(x[28]) | uint64(x[29])<<8 | uint64(x[30])<<16 | uint64(x[31])<<24 |
		uint64(x[32])<<32 | uint64(x[33])<<40 | uint64(x[34])<<48

	// Bits 280:336 (bytes 35:41, shift 0, mask 56).
	v.l5 = uint64(x[35]) | uint64(x[36])<<8 | uint64(x[37])<<16 | uint64(x[38])<<24 |
		uint64(x[39])<<32 | uint64(x[40])<<40 | uint64(x[41])<<48

	// Bits 336:392 (bytes 42:48, shift 0, mask 56).
	v.l6 = uint64(x[42]) | uint64(x[43])<<8 | uint64(x[44])<<16 | uint64(x[45])<<24 |
		uint64(x[46])<<32 | uint64(x[47])<<40 | uint64(x[48])<<48

	// Bits 392:448 (bytes 49:55, shift 0, mask 56).
	v.l7 = uint64(x[49]) | uint64(x[50])<<8 | uint64(x[51])<<16 | uint64(x[52])<<24 |
		uint64(x[53])<<32 | uint64(x[54])<<40 | uint64(x[55])<<48

	return v, nil
}

// Bytes returns the canonical 56-byte little-endian encoding of v.
func (v *Element) Bytes() []byte {
	var out [56]byte
	return v.bytes(&out)
}

func (v *Element) bytes(out *[56]byte) []byte {
	t := *v
	t.reduce()

	out[0] = byte(t.l0)
	out[1] = byte(t.l0 >> 8)
	out[2] = byte(t.l0 >> 16)
	out[3] = byte(t.l0 >> 24)
	out[4] = byte(t.l0 >> 32)
	out[5] = byte(t.l0 >> 40)
	out[6] = byte(t.l0 >> 48)

	out[7] = byte(t.l1)
	out[8] = byte(t.l1 >> 8)
	out[9] = byte(t.l1 >> 16)
	out[10] = byte(t.l1 >> 24)
	out[11] = byte(t.l1 >> 32)
	out[12] = byte(t.l1 >> 40)
	out[13] = byte(t.l1 >> 48)

	out[14] = byte(t.l2)
	out[15] = byte(t.l2 >> 8)
	out[16] = byte(t.l2 >> 16)
	out[17] = byte(t.l2 >> 24)
	out[18] = byte(t.l2 >> 32)
	out[19] = byte(t.l2 >> 40)
	out[20] = byte(t.l2 >> 48)

	out[21] = byte(t.l3)
	out[22] = byte(t.l3 >> 8)
	out[23] = byte(t.l3 >> 16)
	out[24] = byte(t.l3 >> 24)
	out[25] = byte(t.l3 >> 32)
	out[26] = byte(t.l3 >> 40)
	out[27] = byte(t.l3 >> 48)

	out[28] = byte(t.l4)
	out[29] = byte(t.l4 >> 8)
	out[30] = byte(t.l4 >> 16)
	out[31] = byte(t.l4 >> 24)
	out[32] = byte(t.l4 >> 32)
	out[33] = byte(t.l4 >> 40)
	out[34] = byte(t.l4 >> 48)

	out[35] = byte(t.l5)
	out[36] = byte(t.l5 >> 8)
	out[37] = byte(t.l5 >> 16)
	out[38] = byte(t.l5 >> 24)
	out[39] = byte(t.l5 >> 32)
	out[40] = byte(t.l5 >> 40)
	out[41] = byte(t.l5 >> 48)

	out[42] = byte(t.l6)
	out[43] = byte(t.l6 >> 8)
	out[44] = byte(t.l6 >> 16)
	out[45] = byte(t.l6 >> 24)
	out[46] = byte(t.l6 >> 32)
	out[47] = byte(t.l6 >> 40)
	out[48] = byte(t.l6 >> 48)

	out[49] = byte(t.l7)
	out[50] = byte(t.l7 >> 8)
	out[51] = byte(t.l7 >> 16)
	out[52] = byte(t.l7 >> 24)
	out[53] = byte(t.l7 >> 32)
	out[54] = byte(t.l7 >> 40)
	out[55] = byte(t.l7 >> 48)

	return out[:]
}

// Equal returns 1 if v and u are equal, and 0 otherwise.
func (v *Element) Equal(u *Element) int {
	sa, sv := u.Bytes(), v.Bytes()
	return subtle.ConstantTimeCompare(sa, sv)
}

// mask64Bits returns 0xffffffff if cond is 1, and 0 otherwise.
func mask64Bits(cond int) uint64 { return ^(uint64(cond) - 1) }

// Select sets v to a if cond == 1, and to b if cond == 0.
func (v *Element) Select(a, b *Element, cond int) *Element {
	m := mask64Bits(cond)
	v.l0 = (m & a.l0) | (^m & b.l0)
	v.l1 = (m & a.l1) | (^m & b.l1)
	v.l2 = (m & a.l2) | (^m & b.l2)
	v.l3 = (m & a.l3) | (^m & b.l3)
	v.l4 = (m & a.l4) | (^m & b.l4)
	v.l5 = (m & a.l5) | (^m & b.l5)
	v.l6 = (m & a.l6) | (^m & b.l6)
	v.l7 = (m & a.l7) | (^m & b.l7)
	return v
}

// Swap swaps v and u if cond == 1 or leaves them unchanged if cond == 0, and returns v.
func (v *Element) Swap(u *Element, cond int) {
	m := mask64Bits(cond)
	t := m & (v.l0 ^ u.l0)
	v.l0 ^= t
	u.l0 ^= t
	t = m & (v.l1 ^ u.l1)
	v.l1 ^= t
	u.l1 ^= t
	t = m & (v.l2 ^ u.l2)
	v.l2 ^= t
	u.l2 ^= t
	t = m & (v.l3 ^ u.l3)
	v.l3 ^= t
	u.l3 ^= t
	t = m & (v.l4 ^ u.l4)
	v.l4 ^= t
	u.l4 ^= t
	t = m & (v.l5 ^ u.l5)
	v.l5 ^= t
	u.l5 ^= t
	t = m & (v.l6 ^ u.l6)
	v.l6 ^= t
	u.l6 ^= t
	t = m & (v.l7 ^ u.l7)
	v.l7 ^= t
	u.l7 ^= t
}

// IsNegative returns 1 if v is negative, and 0 otherwise.
func (v *Element) IsNegative() int {
	return int(v.Bytes()[0] & 1)
}

// Absolute sets v to |u|, and returns v.
func (v *Element) Absolute(u *Element) *Element {
	return v.Select(new(Element).Negate(u), u, u.IsNegative())
}

// Multiply sets v = x * y, and returns v.
func (v *Element) Multiply(x, y *Element) *Element {
	feMul(v, x, y)
	return v
}

// Square sets v = x * x, and returns v.
func (v *Element) Square(x *Element) *Element {
	feSquare(v, x)
	return v
}

// SquareN sets v = x^(2^n), and returns v. n must be positive.
func (v *Element) SquareN(x *Element, n int) *Element {
	feSquare(v, x)
	for range n - 1 {
		feSquare(v, v)
	}
	return v
}

// Mult32 sets v = x * y, and returns v.
func (v *Element) Mult32(x *Element, y uint32) *Element {
	x0lo, x0hi := mul56(x.l0, y)
	x1lo, x1hi := mul56(x.l1, y)
	x2lo, x2hi := mul56(x.l2, y)
	x3lo, x3hi := mul56(x.l3, y)
	x4lo, x4hi := mul56(x.l4, y)
	x5lo, x5hi := mul56(x.l5, y)
	x6lo, x6hi := mul56(x.l6, y)
	x7lo, x7hi := mul56(x.l7, y)
	v.l0 = x0lo + x7hi
	v.l1 = x1lo + x0hi
	v.l2 = x2lo + x1hi
	v.l3 = x3lo + x2hi
	v.l4 = x4lo + x3hi + x7hi
	v.l5 = x5lo + x4hi
	v.l6 = x6lo + x5hi
	v.l7 = x7lo + x6hi
	// The hi portions are going to be only 33 bits, plus any previous excess,
	// so we can skip the carry propagation.
	return v
}

// mul56 returns lo + hi * 2^56 = a * b.
func mul56(a uint64, b uint32) (lo uint64, hi uint64) {
	h, l := bits.Mul64(a, uint64(b))
	lo = l & maskLow56Bits
	hi = (h << 8) | (l >> 56)
	return
}

// SqrtRatio sets r to the non-negative square root of the ratio of u and v.
//
// If u/v is square, SqrtRatio returns r and 1. If u/v is not square,
// SqrtRatio sets r according to Section 5.2 of
// draft-irtf-cfrg-ristretto255-decaf448-04, and returns r and 0.
func (r *Element) SqrtRatio(u, v *Element) (R *Element, wasSquare int) {
	var uv Element
	uv.Multiply(u, v)
	uv.Power446(&uv)
	r.Multiply(u, &uv)

	var check Element
	check.Square(r)
	check.Multiply(v, &check)
	wasSquare = check.Equal(u)

	return r, wasSquare
}
