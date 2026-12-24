// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"math/big"
	"testing"
)

func TestProjLookupTable(t *testing.T) {
	var table projLookupTable
	table.FromP3(B)

	for x := int8(-8); x <= 8; x++ {
		var got projCached
		table.SelectInto(&got, x)
		checkMultiple(t, new(projP1xP1).Add(I, &got), x)
	}
}

func TestAffineLookupTable(t *testing.T) {
	var table affineLookupTable
	table.FromP3(B)

	for x := int8(-8); x <= 8; x++ {
		var got affineCached
		table.SelectInto(&got, x)
		checkMultiple(t, new(projP1xP1).AddAffine(I, &got), x)
	}
}

func TestNafLookupTable5(t *testing.T) {
	var table nafLookupTable5
	table.FromP3(B)

	for x := int8(1); x < 16; x += 2 {
		var got projCached
		table.SelectInto(&got, x)
		checkMultiple(t, new(projP1xP1).Add(I, &got), x)
		checkMultiple(t, new(projP1xP1).Sub(I, &got), -x)
	}
}

func TestNafLookupTable8(t *testing.T) {
	var table nafLookupTable8
	table.FromP3(B)

	for x := 1; x < 128; x += 2 {
		var got affineCached
		table.SelectInto(&got, int8(x))
		checkMultiple(t, new(projP1xP1).AddAffine(I, &got), int8(x))
		checkMultiple(t, new(projP1xP1).SubAffine(I, &got), -int8(x))
	}
}

func checkMultiple(t *testing.T, p *projP1xP1, x int8) {
	t.Helper()
	n := big.NewInt(int64(x))
	n.Mod(n, orderBig)
	want := new(Point).ScalarMult(bigToScalar(t, n), B)

	got := new(Point).fromP1xP1(p)
	if got.Equal(want) != 1 {
		t.Errorf("wrong multiple for %d", x)
	}
	checkOnCurve(t, got)
}
