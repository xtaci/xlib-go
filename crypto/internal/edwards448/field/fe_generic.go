// Copyright (c) 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import "math/bits"

// uint128 holds a 128-bit number as two 64-bit limbs, for use with the
// bits.Mul64 and bits.Add64 intrinsics.
type uint128 struct {
	lo, hi uint64
}

// mul returns a * b.
func mul(a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)
	return uint128{lo, hi}
}

// addMul returns v + a * b.
func addMul(v uint128, a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)
	lo, c := bits.Add64(lo, v.lo, 0)
	hi, _ = bits.Add64(hi, v.hi, c)
	return uint128{lo, hi}
}

// add128 returns a + b.
func add128(a, b uint128) uint128 {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, _ := bits.Add64(a.hi, b.hi, c)
	return uint128{lo, hi}
}

// sub128 returns a - b.
func sub128(a, b uint128) uint128 {
	lo, c := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, c)
	return uint128{lo, hi}
}

// shiftRightBy56 returns a >> 56. a is assumed to be at most 117 bits.
func shiftRightBy56(a uint128) uint64 {
	return (a.hi << (64 - 56)) | (a.lo >> 56)
}

func feMulGeneric(v, a, b *Element) {
	a0 := a.l0
	a1 := a.l1
	a2 := a.l2
	a3 := a.l3
	a4 := a.l4
	a5 := a.l5
	a6 := a.l6
	a7 := a.l7

	b0 := b.l0
	b1 := b.l1
	b2 := b.l2
	b3 := b.l3
	b4 := b.l4
	b5 := b.l5
	b6 := b.l6
	b7 := b.l7

	// Reduction identity: 2^448 ≡ 2^224 + 1 (mod p). Splitting the inputs in
	// halves at t = 2^224, so that t^2 = t + 1, one level of Karatsuba
	// multiplication takes 48 limb products instead of 64:
	//
	//   a * b = (L + H) + (M - L) * t
	//
	//   L = (a0..a3) * (b0..b3)
	//   H = (a4..a7) * (b4..b7)
	//   M = (a0+a4..a3+a7) * (b0+b4..b3+b7)
	//
	// L, H and M have seven columns each. The ones past the fourth are folded
	// back using the same identity:
	//
	//   r[k]   = L[k] + H[k] + M[k+4] - L[k+4]
	//   r[k+4] = M[k] - L[k] + M[k+4] + H[k+4]
	//
	// The columns never underflow, as every product in L is part of M.

	// l0..l6 = L
	l0 := mul(a0, b0)

	l1 := mul(a0, b1)
	l1 = addMul(l1, a1, b0)

	l2 := mul(a0, b2)
	l2 = addMul(l2, a1, b1)
	l2 = addMul(l2, a2, b0)

	l3 := mul(a0, b3)
	l3 = addMul(l3, a1, b2)
	l3 = addMul(l3, a2, b1)
	l3 = addMul(l3, a3, b0)

	l4 := mul(a1, b3)
	l4 = addMul(l4, a2, b2)
	l4 = addMul(l4, a3, b1)

	l5 := mul(a2, b3)
	l5 = addMul(l5, a3, b2)

	l6 := mul(a3, b3)

	// r0..r3 = L[0..3] + H[0..3]
	r0 := addMul(l0, a4, b4)

	r1 := addMul(l1, a4, b5)
	r1 = addMul(r1, a5, b4)

	r2 := addMul(l2, a4, b6)
	r2 = addMul(r2, a5, b5)
	r2 = addMul(r2, a6, b4)

	r3 := addMul(l3, a4, b7)
	r3 = addMul(r3, a5, b6)
	r3 = addMul(r3, a6, b5)
	r3 = addMul(r3, a7, b4)

	// r4..r6 = H[4..6]
	r4 := mul(a5, b7)
	r4 = addMul(r4, a6, b6)
	r4 = addMul(r4, a7, b5)

	r5 := mul(a6, b7)
	r5 = addMul(r5, a7, b6)

	r6 := mul(a7, b7)

	a0 += a4
	a1 += a5
	a2 += a6
	a3 += a7

	b0 += b4
	b1 += b5
	b2 += b6
	b3 += b7

	// m4..m6 = M[4..6]
	m4 := mul(a1, b3)
	m4 = addMul(m4, a2, b2)
	m4 = addMul(m4, a3, b1)

	m5 := mul(a2, b3)
	m5 = addMul(m5, a3, b2)

	m6 := mul(a3, b3)

	r0 = sub128(add128(r0, m4), l4)
	r1 = sub128(add128(r1, m5), l5)
	r2 = sub128(add128(r2, m6), l6)

	r4 = add128(r4, m4)
	r4 = addMul(r4, a0, b0)
	r4 = sub128(r4, l0)

	r5 = add128(r5, m5)
	r5 = addMul(r5, a0, b1)
	r5 = addMul(r5, a1, b0)
	r5 = sub128(r5, l1)

	r6 = add128(r6, m6)
	r6 = addMul(r6, a0, b2)
	r6 = addMul(r6, a1, b1)
	r6 = addMul(r6, a2, b0)
	r6 = sub128(r6, l2)

	r7 := mul(a0, b3)
	r7 = addMul(r7, a1, b2)
	r7 = addMul(r7, a2, b1)
	r7 = addMul(r7, a3, b0)
	r7 = sub128(r7, l3)

	c0 := shiftRightBy56(r0)
	c1 := shiftRightBy56(r1)
	c2 := shiftRightBy56(r2)
	c3 := shiftRightBy56(r3)
	c4 := shiftRightBy56(r4)
	c5 := shiftRightBy56(r5)
	c6 := shiftRightBy56(r6)
	c7 := shiftRightBy56(r7)

	rr0 := r0.lo&maskLow56Bits + c7
	rr1 := r1.lo&maskLow56Bits + c0
	rr2 := r2.lo&maskLow56Bits + c1
	rr3 := r3.lo&maskLow56Bits + c2
	rr4 := r4.lo&maskLow56Bits + c3 + c7
	rr5 := r5.lo&maskLow56Bits + c4
	rr6 := r6.lo&maskLow56Bits + c5
	rr7 := r7.lo&maskLow56Bits + c6

	v.l0 = rr0&maskLow56Bits + rr7>>56
	v.l1 = rr1&maskLow56Bits + rr0>>56
	v.l2 = rr2&maskLow56Bits + rr1>>56
	v.l3 = rr3&maskLow56Bits + rr2>>56
	v.l4 = rr4&maskLow56Bits + rr3>>56 + rr7>>56
	v.l5 = rr5&maskLow56Bits + rr4>>56
	v.l6 = rr6&maskLow56Bits + rr5>>56
	v.l7 = rr7&maskLow56Bits + rr6>>56
}

func feSquareGeneric(v, a *Element) {
	l0 := a.l0
	l1 := a.l1
	l2 := a.l2
	l3 := a.l3
	l4 := a.l4
	l5 := a.l5
	l6 := a.l6
	l7 := a.l7

	// Same as feMulGeneric but exploits symmetry: a_i*a_j appears twice and
	// folds into a single multiply by 2*a_i. It takes 30 limb products.

	l0_2 := l0 * 2
	l1_2 := l1 * 2
	l2_2 := l2 * 2

	// L
	ll0 := mul(l0, l0)
	ll1 := mul(l0_2, l1)
	ll2 := mul(l0_2, l2)
	ll2 = addMul(ll2, l1, l1)
	ll3 := mul(l0_2, l3)
	ll3 = addMul(ll3, l1_2, l2)
	ll4 := mul(l1_2, l3)
	ll4 = addMul(ll4, l2, l2)
	ll5 := mul(l2_2, l3)
	ll6 := mul(l3, l3)

	l4_2 := l4 * 2
	l5_2 := l5 * 2
	l6_2 := l6 * 2

	// r0..r3 = L[0..3] + H[0..3], r4..r6 = H[4..6]
	r0 := addMul(ll0, l4, l4)
	r1 := addMul(ll1, l4_2, l5)
	r2 := addMul(ll2, l4_2, l6)
	r2 = addMul(r2, l5, l5)
	r3 := addMul(ll3, l4_2, l7)
	r3 = addMul(r3, l5_2, l6)
	r4 := mul(l5_2, l7)
	r4 = addMul(r4, l6, l6)
	r5 := mul(l6_2, l7)
	r6 := mul(l7, l7)

	l0 += l4
	l1 += l5
	l2 += l6
	l3 += l7

	l0_2 = l0 * 2
	l1_2 = l1 * 2
	l2_2 = l2 * 2

	// m4..m6 = M[4..6]
	m4 := mul(l1_2, l3)
	m4 = addMul(m4, l2, l2)
	m5 := mul(l2_2, l3)
	m6 := mul(l3, l3)

	r0 = sub128(add128(r0, m4), ll4)
	r1 = sub128(add128(r1, m5), ll5)
	r2 = sub128(add128(r2, m6), ll6)

	r4 = add128(r4, m4)
	r4 = addMul(r4, l0, l0)
	r4 = sub128(r4, ll0)

	r5 = add128(r5, m5)
	r5 = addMul(r5, l0_2, l1)
	r5 = sub128(r5, ll1)

	r6 = add128(r6, m6)
	r6 = addMul(r6, l0_2, l2)
	r6 = addMul(r6, l1, l1)
	r6 = sub128(r6, ll2)

	r7 := mul(l0_2, l3)
	r7 = addMul(r7, l1_2, l2)
	r7 = sub128(r7, ll3)

	c0 := shiftRightBy56(r0)
	c1 := shiftRightBy56(r1)
	c2 := shiftRightBy56(r2)
	c3 := shiftRightBy56(r3)
	c4 := shiftRightBy56(r4)
	c5 := shiftRightBy56(r5)
	c6 := shiftRightBy56(r6)
	c7 := shiftRightBy56(r7)

	rr0 := r0.lo&maskLow56Bits + c7
	rr1 := r1.lo&maskLow56Bits + c0
	rr2 := r2.lo&maskLow56Bits + c1
	rr3 := r3.lo&maskLow56Bits + c2
	rr4 := r4.lo&maskLow56Bits + c3 + c7
	rr5 := r5.lo&maskLow56Bits + c4
	rr6 := r6.lo&maskLow56Bits + c5
	rr7 := r7.lo&maskLow56Bits + c6

	v.l0 = rr0&maskLow56Bits + rr7>>56
	v.l1 = rr1&maskLow56Bits + rr0>>56
	v.l2 = rr2&maskLow56Bits + rr1>>56
	v.l3 = rr3&maskLow56Bits + rr2>>56
	v.l4 = rr4&maskLow56Bits + rr3>>56 + rr7>>56
	v.l5 = rr5&maskLow56Bits + rr4>>56
	v.l6 = rr6&maskLow56Bits + rr5>>56
	v.l7 = rr7&maskLow56Bits + rr6>>56
}

// carryPropagate brings the limbs below 57 bits by applying the reduction
// identity (a * 2^448 + b = a * 2^224 + a + b) to the l7 carry.
func (v *Element) carryPropagate() *Element {
	c0 := v.l0 >> 56
	c1 := v.l1 >> 56
	c2 := v.l2 >> 56
	c3 := v.l3 >> 56
	c4 := v.l4 >> 56
	c5 := v.l5 >> 56
	c6 := v.l6 >> 56
	c7 := v.l7 >> 56

	// c7 is at most 64 - 56 = 8 bits, so the final l0 will be at most 57 bits.
	v.l0 = v.l0&maskLow56Bits + c7
	v.l1 = v.l1&maskLow56Bits + c0
	v.l2 = v.l2&maskLow56Bits + c1
	v.l3 = v.l3&maskLow56Bits + c2
	v.l4 = v.l4&maskLow56Bits + c3 + c7
	v.l5 = v.l5&maskLow56Bits + c4
	v.l6 = v.l6&maskLow56Bits + c5
	v.l7 = v.l7&maskLow56Bits + c6

	return v
}
