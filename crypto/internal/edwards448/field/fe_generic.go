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

// lsh128 returns 2 * a.
func lsh128(a uint128) uint128 {
	return uint128{a.lo << 1, (a.hi << 1) | (a.lo >> 63)}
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

	// Reduction identity: 2^448 ≡ 2^224 + 1 (mod p), so the overflowed limbs
	// fold back into the low half with coefficient 1 or 2:
	//
	//   r8  * 2^448  →  r0  += r8,  r4  += r8
	//   r9  * 2^504  →  r1  += r9,  r5  += r9
	//   r10 * 2^560  →  r2  += r10, r6  += r10
	//   r11 * 2^616  →  r3  += r11, r7  += r11
	//   r12 * 2^672  →  r0  += r12, r4  += 2*r12
	//   r13 * 2^728  →  r1  += r13, r5  += 2*r13
	//   r14 * 2^784  →  r2  += r14, r6  += 2*r14

	a7b1 := mul(a7, b1)
	a6b2 := mul(a6, b2)
	a5b3 := mul(a5, b3)
	a4b4 := mul(a4, b4)
	a3b5 := mul(a3, b5)
	a2b6 := mul(a2, b6)
	a1b7 := mul(a1, b7)

	a7b2 := mul(a7, b2)
	a6b3 := mul(a6, b3)
	a5b4 := mul(a5, b4)
	a4b5 := mul(a4, b5)
	a3b6 := mul(a3, b6)
	a2b7 := mul(a2, b7)

	a7b3 := mul(a7, b3)
	a6b4 := mul(a6, b4)
	a5b5 := mul(a5, b5)
	a4b6 := mul(a4, b6)
	a3b7 := mul(a3, b7)

	a7b4 := mul(a7, b4)
	a6b5 := mul(a6, b5)
	a5b6 := mul(a5, b6)
	a4b7 := mul(a4, b7)

	a7b5 := mul(a7, b5)
	a6b6 := mul(a6, b6)
	a5b7 := mul(a5, b7)

	a7b6 := mul(a7, b6)
	a6b7 := mul(a6, b7)

	a7b7 := mul(a7, b7)

	// r0 = a0b0 + a7b1 + a6b2 + a5b3 + a4b4 + a3b5 + a7b5 + a2b6 + a6b6 + a1b7 + a5b7
	r0 := mul(a0, b0)
	r0 = add128(r0, a7b1)
	r0 = add128(r0, a6b2)
	r0 = add128(r0, a5b3)
	r0 = add128(r0, a4b4)
	r0 = add128(r0, a3b5)
	r0 = add128(r0, a7b5)
	r0 = add128(r0, a2b6)
	r0 = add128(r0, a6b6)
	r0 = add128(r0, a1b7)
	r0 = add128(r0, a5b7)

	// r1 = a1b0 + a0b1 + a7b2 + a6b3 + a5b4 + a4b5 + a3b6 + a7b6 + a2b7 + a6b7
	r1 := mul(a1, b0)
	r1 = addMul(r1, a0, b1)
	r1 = addMul(r1, a7, b2)
	r1 = addMul(r1, a6, b3)
	r1 = addMul(r1, a5, b4)
	r1 = addMul(r1, a4, b5)
	r1 = addMul(r1, a3, b6)
	r1 = add128(r1, a7b6)
	r1 = addMul(r1, a2, b7)
	r1 = add128(r1, a6b7)

	// r2 = a2b0 + a1b1 + a0b2 + a7b3 + a6b4 + a5b5 + a4b6 + a3b7 + a7b7
	r2 := mul(a2, b0)
	r2 = addMul(r2, a1, b1)
	r2 = addMul(r2, a0, b2)
	r2 = add128(r2, a7b3)
	r2 = add128(r2, a6b4)
	r2 = add128(r2, a5b5)
	r2 = add128(r2, a4b6)
	r2 = add128(r2, a3b7)
	r2 = add128(r2, a7b7)

	// r3 = a3b0 + a2b1 + a1b2 + a0b3 + a7b4 + a6b5 + a5b6 + a4b7
	r3 := mul(a3, b0)
	r3 = addMul(r3, a2, b1)
	r3 = addMul(r3, a1, b2)
	r3 = addMul(r3, a0, b3)
	r3 = add128(r3, a7b4)
	r3 = add128(r3, a6b5)
	r3 = add128(r3, a5b6)
	r3 = add128(r3, a4b7)

	// r4 = 2*(a7b5 + a6b6 + a5b7)
	//    + a4b0 + a3b1 + a7b1 + a2b2 + a6b2 + a1b3 + a5b3
	//    + a0b4 + a4b4 + a3b5 + a2b6 + a1b7
	r4 := add128(a7b5, a6b6)
	r4 = add128(r4, a5b7)
	r4 = lsh128(r4)
	r4 = addMul(r4, a4, b0)
	r4 = addMul(r4, a3, b1)
	r4 = add128(r4, a7b1)
	r4 = addMul(r4, a2, b2)
	r4 = add128(r4, a6b2)
	r4 = addMul(r4, a1, b3)
	r4 = add128(r4, a5b3)
	r4 = addMul(r4, a0, b4)
	r4 = addMul(r4, a4, b4)
	r4 = addMul(r4, a3, b5)
	r4 = addMul(r4, a2, b6)
	r4 = addMul(r4, a1, b7)

	// r5 = 2*(a7b6 + a6b7)
	//    + a5b0 + a4b1 + a3b2 + a7b2 + a2b3 + a6b3 + a1b4 + a5b4
	//    + a0b5 + a4b5 + a3b6 + a2b7
	r5 := lsh128(add128(a7b6, a6b7))
	r5 = addMul(r5, a5, b0)
	r5 = addMul(r5, a4, b1)
	r5 = addMul(r5, a3, b2)
	r5 = add128(r5, a7b2)
	r5 = addMul(r5, a2, b3)
	r5 = add128(r5, a6b3)
	r5 = addMul(r5, a1, b4)
	r5 = add128(r5, a5b4)
	r5 = addMul(r5, a0, b5)
	r5 = add128(r5, a4b5) // 用预计算值，之前是 addMul(r5, a4, b5) 导致 unused
	r5 = add128(r5, a3b6)
	r5 = add128(r5, a2b7)

	// r6 = a6b0 + a5b1 + a4b2 + a3b3 + a7b3 + a2b4 + a6b4 + a1b5 + a5b5
	//    + a0b6 + a4b6 + a3b7 + 2*a7b7
	r6 := mul(a6, b0)
	r6 = addMul(r6, a5, b1)
	r6 = addMul(r6, a4, b2)
	r6 = addMul(r6, a3, b3)
	r6 = add128(r6, a7b3)
	r6 = addMul(r6, a2, b4)
	r6 = add128(r6, a6b4)
	r6 = addMul(r6, a1, b5)
	r6 = add128(r6, a5b5)
	r6 = addMul(r6, a0, b6)
	r6 = add128(r6, a4b6)
	r6 = addMul(r6, a3, b7)
	r6 = add128(r6, lsh128(a7b7))

	// r7 = a7b0 + a6b1 + a5b2 + a4b3 + a3b4 + a7b4 + a2b5 + a6b5
	//    + a1b6 + a5b6 + a0b7 + a4b7
	r7 := mul(a7, b0)
	r7 = addMul(r7, a6, b1)
	r7 = addMul(r7, a5, b2)
	r7 = addMul(r7, a4, b3)
	r7 = addMul(r7, a3, b4)
	r7 = add128(r7, a7b4)
	r7 = addMul(r7, a2, b5)
	r7 = add128(r7, a6b5)
	r7 = addMul(r7, a1, b6)
	r7 = add128(r7, a5b6)
	r7 = addMul(r7, a0, b7)
	r7 = add128(r7, a4b7)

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

func feSquare(v, a *Element) {
	l0 := a.l0
	l1 := a.l1
	l2 := a.l2
	l3 := a.l3
	l4 := a.l4
	l5 := a.l5
	l6 := a.l6
	l7 := a.l7

	// Same as feMulGeneric but exploits symmetry: a_i*a_j appears twice and
	// folds into a single *2 multiply (via lsh128).

	a1a7 := mul(l1, l7)

	a2a6 := mul(l2, l6)
	a2a7 := mul(l2, l7)

	a3a5 := mul(l3, l5)
	a3a6 := mul(l3, l6)
	a3a7 := mul(l3, l7)

	a4a4 := mul(l4, l4)
	a4a5 := mul(l4, l5)
	a4a6 := mul(l4, l6)
	a4a7 := mul(l4, l7)

	a5a5 := mul(l5, l5)
	a5a6 := mul(l5, l6)
	a5a7 := mul(l5, l7)

	a6a6 := mul(l6, l6)
	a6a7 := mul(l6, l7)

	a7a7 := mul(l7, l7)

	// r0 = l0l0 + 2*(l1l7 + l2l6 + l3l5 + l5l7) + l4l4 + l6l6
	r0 := a1a7
	r0 = add128(r0, a2a6)
	r0 = add128(r0, a3a5)
	r0 = add128(r0, a5a7)
	r0 = lsh128(r0)
	r0 = addMul(r0, l0, l0)
	r0 = add128(r0, a4a4)
	r0 = add128(r0, a6a6)

	// r1 = 2*(l0l1 + l2l7 + l3l6 + l4l5 + l6l7)
	r1 := mul(l0, l1)
	r1 = add128(r1, a2a7)
	r1 = add128(r1, a3a6)
	r1 = add128(r1, a4a5)
	r1 = add128(r1, a6a7)
	r1 = lsh128(r1)

	// r2 = 2*(l0l2 + l3l7 + l4l6) + l1l1 + l5l5 + l7l7
	r2 := mul(l0, l2)
	r2 = add128(r2, a3a7)
	r2 = add128(r2, a4a6)
	r2 = lsh128(r2)
	r2 = addMul(r2, l1, l1)
	r2 = add128(r2, a5a5)
	r2 = addMul(r2, l7, l7)

	// r3 = 2*(l0l3 + l1l2 + l4l7 + l5l6)
	r3 := mul(l0, l3)
	r3 = addMul(r3, l1, l2)
	r3 = add128(r3, a4a7)
	r3 = add128(r3, a5a6)
	r3 = lsh128(r3)

	// r4 = 2*(l0l4 + l1l3 + l1l7 + l2l6 + l3l5 + l5l7) + l2l2 + l4l4 + 2*l6l6
	r4 := lsh128(a5a7)
	r4 = add128(r4, a6a6)
	r4 = addMul(r4, l0, l4)
	r4 = addMul(r4, l1, l3)
	r4 = add128(r4, a1a7)
	r4 = add128(r4, a2a6)
	r4 = add128(r4, a3a5)
	r4 = lsh128(r4)
	r4 = addMul(r4, l2, l2)
	r4 = add128(r4, a4a4)

	// r5 = 2*(l0l5 + l1l4 + l2l3 + l2l7 + l3l6 + l4l5 + l6l7)
	r5 := lsh128(a6a7)
	r5 = addMul(r5, l0, l5)
	r5 = addMul(r5, l1, l4)
	r5 = addMul(r5, l2, l3)
	r5 = add128(r5, a2a7)
	r5 = add128(r5, a3a6)
	r5 = add128(r5, a4a5)
	r5 = lsh128(r5)

	// r6 = 2*(l0l6 + l1l5 + l2l4 + l3l7) + l3l3 + l5l5 + 2*l7l7
	r6 := a7a7
	r6 = addMul(r6, l0, l6)
	r6 = addMul(r6, l1, l5)
	r6 = addMul(r6, l2, l4)
	r6 = add128(r6, a3a7)
	r6 = add128(r6, a4a6)
	r6 = lsh128(r6)
	r6 = addMul(r6, l3, l3)
	r6 = add128(r6, a5a5)

	// r7 = 2*(l0l7 + l1l6 + l2l5 + l3l4 + l4l7 + l5l6)
	r7 := mul(l0, l7)
	r7 = addMul(r7, l1, l6)
	r7 = addMul(r7, l2, l5)
	r7 = addMul(r7, l3, l4)
	r7 = add128(r7, a4a7)
	r7 = add128(r7, a5a6)
	r7 = lsh128(r7)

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

// feSquareN squares a n times and writes the result to v.
// It uses local variables to keep limbs in registers.
func feSquareN(v, a *Element, n int) {
	l0 := a.l0
	l1 := a.l1
	l2 := a.l2
	l3 := a.l3
	l4 := a.l4
	l5 := a.l5
	l6 := a.l6
	l7 := a.l7

	for range n {
		a1a7 := mul(l1, l7)

		a2a6 := mul(l2, l6)
		a2a7 := mul(l2, l7)

		a3a5 := mul(l3, l5)
		a3a6 := mul(l3, l6)
		a3a7 := mul(l3, l7)

		a4a4 := mul(l4, l4)
		a4a5 := mul(l4, l5)
		a4a6 := mul(l4, l6)
		a4a7 := mul(l4, l7)

		a5a5 := mul(l5, l5)
		a5a6 := mul(l5, l6)
		a5a7 := mul(l5, l7)

		a6a6 := mul(l6, l6)
		a6a7 := mul(l6, l7)

		a7a7 := mul(l7, l7)

		r0 := a1a7
		r0 = add128(r0, a2a6)
		r0 = add128(r0, a3a5)
		r0 = add128(r0, a5a7)
		r0 = lsh128(r0)
		r0 = addMul(r0, l0, l0)
		r0 = add128(r0, a4a4)
		r0 = add128(r0, a6a6)

		r1 := mul(l0, l1)
		r1 = add128(r1, a2a7)
		r1 = add128(r1, a3a6)
		r1 = add128(r1, a4a5)
		r1 = add128(r1, a6a7)
		r1 = lsh128(r1)

		r2 := mul(l0, l2)
		r2 = add128(r2, a3a7)
		r2 = add128(r2, a4a6)
		r2 = lsh128(r2)
		r2 = addMul(r2, l1, l1)
		r2 = add128(r2, a5a5)
		r2 = addMul(r2, l7, l7)

		r3 := mul(l0, l3)
		r3 = addMul(r3, l1, l2)
		r3 = add128(r3, a4a7)
		r3 = add128(r3, a5a6)
		r3 = lsh128(r3)

		r4 := lsh128(a5a7)
		r4 = add128(r4, a6a6)
		r4 = addMul(r4, l0, l4)
		r4 = addMul(r4, l1, l3)
		r4 = add128(r4, a1a7)
		r4 = add128(r4, a2a6)
		r4 = add128(r4, a3a5)
		r4 = lsh128(r4)
		r4 = addMul(r4, l2, l2)
		r4 = add128(r4, a4a4)

		r5 := lsh128(a6a7)
		r5 = addMul(r5, l0, l5)
		r5 = addMul(r5, l1, l4)
		r5 = addMul(r5, l2, l3)
		r5 = add128(r5, a2a7)
		r5 = add128(r5, a3a6)
		r5 = add128(r5, a4a5)
		r5 = lsh128(r5)

		r6 := a7a7
		r6 = addMul(r6, l0, l6)
		r6 = addMul(r6, l1, l5)
		r6 = addMul(r6, l2, l4)
		r6 = add128(r6, a3a7)
		r6 = add128(r6, a4a6)
		r6 = lsh128(r6)
		r6 = addMul(r6, l3, l3)
		r6 = add128(r6, a5a5)

		r7 := mul(l0, l7)
		r7 = addMul(r7, l1, l6)
		r7 = addMul(r7, l2, l5)
		r7 = addMul(r7, l3, l4)
		r7 = add128(r7, a4a7)
		r7 = add128(r7, a5a6)
		r7 = lsh128(r7)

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

		l0 = rr0&maskLow56Bits + rr7>>56
		l1 = rr1&maskLow56Bits + rr0>>56
		l2 = rr2&maskLow56Bits + rr1>>56
		l3 = rr3&maskLow56Bits + rr2>>56
		l4 = rr4&maskLow56Bits + rr3>>56 + rr7>>56
		l5 = rr5&maskLow56Bits + rr4>>56
		l6 = rr6&maskLow56Bits + rr5>>56
		l7 = rr7&maskLow56Bits + rr6>>56
	}

	v.l0 = l0
	v.l1 = l1
	v.l2 = l2
	v.l3 = l3
	v.l4 = l4
	v.l5 = l5
	v.l6 = l6
	v.l7 = l7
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
