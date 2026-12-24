// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"github.com/xtaci/xlib-go/crypto/internal/constanttime"
	"github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

// A dynamic lookup table for variable-base, constant-time scalar muls.
type projLookupTable struct {
	points [8]projCached
}

// A precomputed lookup table for fixed-base, constant-time scalar muls.
type affineLookupTable struct {
	points [8]affineCached
}

// A dynamic lookup table for variable-base, variable-time scalar muls.
type nafLookupTable5 struct {
	points [8]projCached
}

// A precomputed lookup table for fixed-base, variable-time scalar muls.
type nafLookupTable8 struct {
	points [64]affineCached
}

// Constructors.

// Builds a lookup table at runtime. Fast.
func (v *projLookupTable) FromP3(q *Point) {
	// Goal: v.points[i] = (i+1)*Q, i.e., Q, 2Q, ..., 8Q
	// This allows lookup of -8Q, ..., -Q, 0, Q, ..., 8Q
	fillCached(v.points[:], q, q)
}

// This is not optimised for speed; fixed-base tables should be precomputed.
func (v *affineLookupTable) FromP3(q *Point) {
	// Goal: v.points[i] = (i+1)*Q, i.e., Q, 2Q, ..., 8Q
	// This allows lookup of -8Q, ..., -Q, 0, Q, ..., 8Q
	fillAffine(v.points[:], q, q)
}

// Builds a lookup table at runtime. Fast.
func (v *nafLookupTable5) FromP3(q *Point) {
	// Goal: v.points[i] = (2*i+1)*Q, i.e., Q, 3Q, 5Q, ..., 15Q
	// This allows lookup of -15Q, ..., -3Q, -Q, 0, Q, 3Q, ..., 15Q
	fillCached(v.points[:], q, new(Point).Add(q, q))
}

// This is not optimised for speed; fixed-base tables should be precomputed.
func (v *nafLookupTable8) FromP3(q *Point) {
	// Goal: v.points[i] = (2*i+1)*Q, i.e., Q, 3Q, 5Q, ..., 127Q
	// This allows lookup of -127Q, ..., -3Q, -Q, 0, Q, 3Q, ..., 127Q
	fillAffine(v.points[:], q, new(Point).Add(q, q))
}

// fillCached sets points[i] = q + i*step.
func fillCached(points []projCached, q, step *Point) {
	points[0].FromP3(q)
	tmpP3 := Point{}
	tmpP1xP1 := projP1xP1{}
	for i := range len(points) - 1 {
		points[i+1].FromP3(tmpP3.fromP1xP1(tmpP1xP1.Add(step, &points[i])))
	}
}

// fillAffine sets points[i] = q + i*step. It inverts all the Z coordinates at
// once, as an inversion is about as expensive as fifty additions.
func fillAffine(points []affineCached, q, step *Point) {
	p3 := make([]Point, len(points))
	p3[0].Set(q)
	for i := range len(points) - 1 {
		p3[i+1].Add(&p3[i], step)
	}

	// prod[i] = Z_0 * Z_1 * ... * Z_i
	prod := make([]field.Element, len(points))
	prod[0].Set(&p3[0].z)
	for i := 1; i < len(points); i++ {
		prod[i].Multiply(&prod[i-1], &p3[i].z)
	}

	var inv, invZ field.Element
	inv.Invert(&prod[len(points)-1])
	for i := len(points) - 1; i > 0; i-- {
		invZ.Multiply(&inv, &prod[i-1])
		inv.Multiply(&inv, &p3[i].z)
		points[i].fromP3(&p3[i], &invZ)
	}
	points[0].fromP3(&p3[0], &inv)
}

// Selectors.

// Set dest to x*Q, where -8 <= x <= 8, in constant time.
func (v *projLookupTable) SelectInto(dest *projCached, x int8) {
	// Compute xabs = |x|
	xmask := x >> 7
	xabs := uint8((x + xmask) ^ xmask)

	dest.Zero()
	for j := 1; j <= 8; j++ {
		// Set dest = j*Q if |x| = j
		cond := constanttime.ByteEq(xabs, uint8(j))
		dest.Select(&v.points[j-1], dest, cond)
	}
	// Now dest = |x|*Q, conditionally negate to get x*Q
	dest.CondNeg(int(xmask & 1))
}

// Set dest to x*Q, where -8 <= x <= 8, in constant time.
func (v *affineLookupTable) SelectInto(dest *affineCached, x int8) {
	// Compute xabs = |x|
	xmask := x >> 7
	xabs := uint8((x + xmask) ^ xmask)

	dest.Zero()
	for j := 1; j <= 8; j++ {
		// Set dest = j*Q if |x| = j
		cond := constanttime.ByteEq(xabs, uint8(j))
		dest.Select(&v.points[j-1], dest, cond)
	}
	// Now dest = |x|*Q, conditionally negate to get x*Q
	dest.CondNeg(int(xmask & 1))
}

// Given odd x with 0 < x < 2^4, return x*Q (in variable time).
func (v *nafLookupTable5) SelectInto(dest *projCached, x int8) {
	*dest = v.points[x/2]
}

// Given odd x with 0 < x < 2^7, return x*Q (in variable time).
func (v *nafLookupTable8) SelectInto(dest *affineCached, x int8) {
	*dest = v.points[x/2]
}
