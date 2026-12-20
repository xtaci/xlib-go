// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"math/big"
	"testing"
	"testing/quick"
)

func scalarFromInt64(x int64) *Scalar {
	n := big.NewInt(x)
	n.Mod(n, orderBig)
	be := n.Bytes()
	var buf [scalarSize]byte
	for i := range be {
		buf[i] = be[len(be)-1-i]
	}
	s, err := new(Scalar).SetCanonicalBytes(buf[:])
	if err != nil {
		panic(err)
	}
	return s
}

func smallScalar(t *testing.T, x int64) *Scalar {
	t.Helper()
	return scalarFromInt64(x)
}

func TestScalarMultSmallScalars(t *testing.T) {
	var z Scalar
	var p Point
	p.ScalarMult(&z, B)
	if I.Equal(&p) != 1 {
		t.Error("0*B != 0")
	}
	checkOnCurve(t, &p)

	s1 := smallScalar(t, 1)
	p.ScalarMult(s1, B)
	if B.Equal(&p) != 1 {
		t.Error("1*B != B")
	}
	checkOnCurve(t, &p)

	s2 := smallScalar(t, 2)
	p.ScalarMult(s2, B)
	var want Point
	want.Add(B, B)
	if want.Equal(&p) != 1 {
		t.Error("2*B != B+B")
	}
	checkOnCurve(t, &p)
}

func TestScalarMultDistributesOverAdd(t *testing.T) {
	scalarMultDistributesOverAdd := func(x, y Scalar) bool {
		var z Scalar
		z.Add(&x, &y)
		var p, q, r, check Point
		p.ScalarMult(&x, B)
		q.ScalarMult(&y, B)
		r.ScalarMult(&z, B)
		check.Add(&p, &q)
		checkOnCurve(t, &p, &q, &r, &check)
		return check.Equal(&r) == 1
	}

	if err := quick.Check(scalarMultDistributesOverAdd, &quick.Config{MaxCount: 20}); err != nil {
		t.Error(err)
	}
}

func TestScalarMultMatchesBaseMult(t *testing.T) {
	scalarMultMatchesBaseMult := func(x Scalar) bool {
		var p, q Point
		p.ScalarMult(&x, B)
		q.ScalarBaseMult(&x)
		checkOnCurve(t, &p, &q)
		return p.Equal(&q) == 1
	}

	if err := quick.Check(scalarMultMatchesBaseMult, &quick.Config{MaxCount: 20}); err != nil {
		t.Error(err)
	}
}

func TestScalarMultOrder(t *testing.T) {
	// [l-1]B = -B and [l-2]B = -[2]B.
	lMinus1 := new(big.Int).Sub(orderBig, big.NewInt(1))
	lMinus2 := new(big.Int).Sub(orderBig, big.NewInt(2))

	var p, negB, twoB, negTwoB Point
	p.ScalarBaseMult(bigToScalar(t, lMinus1))
	negB.Negate(B)
	if p.Equal(&negB) != 1 {
		t.Error("[l-1]B != -B")
	}

	p.ScalarBaseMult(bigToScalar(t, lMinus2))
	twoB.Add(B, B)
	negTwoB.Negate(&twoB)
	if p.Equal(&negTwoB) != 1 {
		t.Error("[l-2]B != -2B")
	}
}

func TestVarTimeDoubleScalarBaseMult(t *testing.T) {
	varTimeDoubleBaseMultMatchesBaseMult := func(x, y Scalar) bool {
		var p, q1, q2, check Point

		p.VarTimeDoubleScalarBaseMult(&x, B, &y)

		q1.ScalarBaseMult(&x)
		q2.ScalarBaseMult(&y)
		check.Add(&q1, &q2)

		checkOnCurve(t, &p, &check, &q1, &q2)
		return p.Equal(&check) == 1
	}

	if err := quick.Check(varTimeDoubleBaseMultMatchesBaseMult, &quick.Config{MaxCount: 10}); err != nil {
		t.Error(err)
	}
}

func TestVarTimeDoubleScalarBaseMultNonIdentity(t *testing.T) {
	s1 := smallScalar(t, 5)
	s2 := smallScalar(t, 7)
	P := new(Point).Add(B, B) // 2B

	var got, want Point
	got.VarTimeDoubleScalarBaseMult(s1, P, s2) // 5*(2B) + 7*B = 17B
	want.ScalarBaseMult(smallScalar(t, 17))
	if got.Equal(&want) != 1 {
		t.Error("VarTimeDoubleScalarBaseMult returned the wrong point")
	}
}

func BenchmarkScalarBaseMult(b *testing.B) {
	var p Point
	s := scalarFromInt64(12345)
	b.ResetTimer()
	for b.Loop() {
		p.ScalarBaseMult(s)
	}
}

func BenchmarkScalarMult(b *testing.B) {
	var p Point
	s := scalarFromInt64(12345)
	b.ResetTimer()
	for b.Loop() {
		p.ScalarMult(s, B)
	}
}
