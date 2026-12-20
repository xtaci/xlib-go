// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import "github.com/xtaci/xlib-go/crypto/internal/constanttime"

// lookupTable holds the small multiples 1*Q, 2*Q, ..., 8*Q of a point Q.
type lookupTable struct {
	points [8]Point
}

// FromP3 builds the table for Q.
func (v *lookupTable) FromP3(q *Point) {
	v.points[0].Set(q)
	for i := 1; i < len(v.points); i++ {
		v.points[i].Add(&v.points[i-1], q)
	}
}

// SelectInto sets dest to x*Q, where -8 <= x <= 8, in constant time.
func (v *lookupTable) SelectInto(dest *Point, x int8) {
	// Compute xabs = |x|.
	xmask := x >> 7
	xabs := uint8((x + xmask) ^ xmask)

	dest.Set(NewIdentityPoint())
	for j := 1; j <= 8; j++ {
		// Set dest = j*Q if |x| = j.
		cond := constanttime.ByteEq(xabs, uint8(j))
		dest.selectFrom(&v.points[j-1], dest, cond)
	}
	// Now dest = |x|*Q; conditionally negate to get x*Q.
	dest.condNeg(int(xmask & 1))
}
