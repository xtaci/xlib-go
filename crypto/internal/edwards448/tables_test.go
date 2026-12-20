// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"math/big"
	"testing"
)

func TestLookupTableFromP3(t *testing.T) {
	var table lookupTable
	table.FromP3(B)
	for i := range table.points {
		checkOnCurve(t, &table.points[i])
	}

	// table.points[i] must equal (i+1)*B.
	for i := range len(table.points) {
		var want Point
		want.ScalarMult(smallScalar(t, int64(i+1)), B)
		if table.points[i].Equal(&want) != 1 {
			t.Errorf("table.points[%d] != %d*B", i, i+1)
		}
	}
}

func TestLookupTableSelectInto(t *testing.T) {
	var table lookupTable
	table.FromP3(B)

	for x := int8(-8); x <= 8; x++ {
		var got Point
		table.SelectInto(&got, x)

		n := big.NewInt(int64(x))
		n.Mod(n, orderBig)
		var want Point
		want.ScalarMult(bigToScalar(t, n), B)

		if got.Equal(&want) != 1 {
			t.Errorf("SelectInto(%d) is wrong", x)
		}
		checkOnCurve(t, &got)
	}
}
