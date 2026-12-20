// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

// ScalarBaseMult sets v = x * B, where B is the canonical generator, and
// returns v.
//
// The scalar multiplication is done in constant time.
func (v *Point) ScalarBaseMult(x *Scalar) *Point {
	return v.ScalarMult(x, generator)
}

// ScalarMult sets v = x * q, and returns v.
//
// The scalar multiplication is done in constant time.
func (v *Point) ScalarMult(x *Scalar, q *Point) *Point {
	checkInitialized(q)

	var table lookupTable
	table.FromP3(q)

	// Write x = sum(x_i * 16^i), with each x_i in [-8, 8]. Then
	// x*Q = 16*( ... 16*(16*(x_113*Q) + x_112*Q) ... ) + x_0*Q.
	digits := x.signedRadix16()

	var acc, multiple Point
	acc.Set(NewIdentityPoint())
	for i := len(digits) - 1; i >= 0; i-- {
		// acc = 16 * acc
		for range 4 {
			acc.double(&acc)
		}
		table.SelectInto(&multiple, digits[i])
		acc.Add(&acc, &multiple)
	}

	v.Set(&acc)
	return v
}

// VarTimeDoubleScalarBaseMult sets v = a * A + b * B, where B is the canonical
// generator, and returns v.
//
// Execution time depends on the inputs.
func (v *Point) VarTimeDoubleScalarBaseMult(a *Scalar, A *Point, b *Scalar) *Point {
	checkInitialized(A)

	var p, q Point
	p.ScalarMult(a, A)
	q.ScalarBaseMult(b)
	return v.Add(&p, &q)
}
