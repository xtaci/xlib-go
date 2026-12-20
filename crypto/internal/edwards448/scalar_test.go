// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"math/big"
	mathrand "math/rand"
	"reflect"
	"testing"
	"testing/quick"
)

// orderBig is the order of the prime-order subgroup of edwards448.
var orderBig, _ = new(big.Int).SetString("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3", 16)

// quickCheckConfig returns a quick.Config that scales the max count by the
// given factor if the -short flag is not set.
func quickCheckConfig(slowScale int) *quick.Config {
	cfg := new(quick.Config)
	if !testing.Short() {
		cfg.MaxCountScale = float64(slowScale)
	}
	return cfg
}

// Generate returns a valid (reduced modulo l) Scalar with a distribution
// weighted towards high, low, and edge values.
func (Scalar) Generate(rand *mathrand.Rand, size int) reflect.Value {
	var b [scalarSize]byte
	rand.Read(b[:])
	// A scalar is at most 446 bits, so the top two bits of the second-to-last
	// byte and the last byte must be zero.
	b[scalarSize-2] &= 0x3f
	b[scalarSize-1] = 0
	switch rand.Intn(20) {
	case 0:
		b = [scalarSize]byte{}
	case 1:
		b[0] = 1
	}
	var s Scalar
	s.setBytesWide(b[:])
	return reflect.ValueOf(s)
}

func bigIntFromLittleEndianBytes(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(be)
}

// scalarToBig returns s as a big.Int.
func scalarToBig(s *Scalar) *big.Int {
	return bigIntFromLittleEndianBytes(s.Bytes())
}

// bigToScalar returns n as a Scalar. n must be in [0, order).
func bigToScalar(t *testing.T, n *big.Int) *Scalar {
	t.Helper()
	var buf [scalarSize]byte
	b := n.Bytes()
	if len(b) > scalarSize {
		t.Fatalf("bigToScalar: value too large")
	}
	for i := range b {
		buf[i] = b[len(b)-1-i]
	}
	s, err := new(Scalar).SetCanonicalBytes(buf[:])
	if err != nil {
		t.Fatalf("bigToScalar: %v", err)
	}
	return s
}

func TestScalarGenerate(t *testing.T) {
	f := func(sc Scalar) bool {
		return isReduced(sc.Bytes())
	}
	if err := quick.Check(f, quickCheckConfig(16)); err != nil {
		t.Errorf("generated unreduced scalar: %v", err)
	}
}

func TestScalarSetCanonicalBytes(t *testing.T) {
	f1 := func(in [scalarSize]byte, sc Scalar) bool {
		in[scalarSize-1] = 0
		in[scalarSize-2] &= 0x3f
		if _, err := sc.SetCanonicalBytes(in[:]); err != nil {
			return false
		}
		repr := sc.Bytes()
		return bytes.Equal(in[:], repr) && isReduced(repr)
	}
	if err := quick.Check(f1, quickCheckConfig(16)); err != nil {
		t.Errorf("failed bytes->scalar->bytes round-trip: %v", err)
	}

	f2 := func(sc1, sc2 Scalar) bool {
		if _, err := sc2.SetCanonicalBytes(sc1.Bytes()); err != nil {
			return false
		}
		return sc1 == sc2
	}
	if err := quick.Check(f2, quickCheckConfig(16)); err != nil {
		t.Errorf("failed scalar->bytes->scalar round-trip: %v", err)
	}

	one := bigToScalar(t, big.NewInt(1))
	minusOne := bigToScalar(t, new(big.Int).Sub(orderBig, big.NewInt(1)))

	expectReject := func(b []byte) {
		t.Helper()
		s := *one
		out, err := s.SetCanonicalBytes(b)
		if err == nil {
			t.Errorf("SetCanonicalBytes worked on a non-canonical value")
		} else if s != *one {
			t.Errorf("SetCanonicalBytes modified its receiver")
		} else if out != nil {
			t.Errorf("SetCanonicalBytes did not return nil with an error")
		}
	}

	expectReject(make([]byte, 32))
	b := minusOne.Bytes()
	b[0] += 1 // now b == l
	expectReject(b)

	// l is not a valid scalar.
	lb := make([]byte, scalarSize)
	lbytes := orderBig.Bytes()
	for i := range lbytes {
		lb[i] = lbytes[len(lbytes)-1-i]
	}
	expectReject(lb)

	// Top bits must be zero: a 57-byte value with a nonzero final byte is
	// larger than 2^448 and therefore not reduced.
	b = one.Bytes()
	b[56] = 1
	expectReject(b)
}

func TestScalarSetUniformBytes(t *testing.T) {
	f := func(in [114]byte) bool {
		var s Scalar
		if _, err := s.SetUniformBytes(in[:]); err != nil {
			return false
		}
		repr := s.Bytes()
		if !isReduced(repr) {
			return false
		}
		inBig := bigIntFromLittleEndianBytes(in[:])
		inBig.Mod(inBig, orderBig)
		return inBig.Cmp(scalarToBig(&s)) == 0
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 50}); err != nil {
		t.Error(err)
	}

	bad := make([]byte, 113)
	if _, err := new(Scalar).SetUniformBytes(bad); err == nil {
		t.Error("SetUniformBytes accepted a wrong length")
	}
}

func TestScalarSetBytesWithClamping(t *testing.T) {
	f := func(in [scalarSize]byte) bool {
		var s Scalar
		if _, err := s.SetBytesWithClamping(in[:]); err != nil {
			return false
		}
		// The clamped value must agree with the explicit RFC 8032 pruning.
		var buf [scalarSize]byte
		copy(buf[:], in[:])
		buf[0] &= 252
		buf[scalarSize-2] |= 0x80
		buf[scalarSize-1] = 0
		want := bigIntFromLittleEndianBytes(buf[:])
		want.Mod(want, orderBig)
		return want.Cmp(scalarToBig(&s)) == 0 && isReduced(s.Bytes())
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 50}); err != nil {
		t.Error(err)
	}

	if _, err := new(Scalar).SetBytesWithClamping(make([]byte, 32)); err == nil {
		t.Error("SetBytesWithClamping accepted a wrong length")
	}
}

func TestScalarAddSubtract(t *testing.T) {
	f := func(a, b Scalar) bool {
		ab, bb := scalarToBig(&a), scalarToBig(&b)

		var sum, diff, neg, t Scalar

		sum.Add(&a, &b)
		wantSum := new(big.Int).Add(ab, bb)
		wantSum.Mod(wantSum, orderBig)
		if wantSum.Cmp(scalarToBig(&sum)) != 0 || !isReduced(sum.Bytes()) {
			return false
		}

		diff.Subtract(&a, &b)
		wantDiff := new(big.Int).Sub(ab, bb)
		wantDiff.Mod(wantDiff, orderBig)
		if wantDiff.Cmp(scalarToBig(&diff)) != 0 || !isReduced(diff.Bytes()) {
			return false
		}

		neg.Negate(&a)
		wantNeg := new(big.Int).Neg(ab)
		wantNeg.Mod(wantNeg, orderBig)
		if wantNeg.Cmp(scalarToBig(&neg)) != 0 || !isReduced(neg.Bytes()) {
			return false
		}

		// a - b == a + (-b)
		t.Negate(&b)
		t.Add(&a, &t)
		return t == diff
	}
	if err := quick.Check(f, quickCheckConfig(16)); err != nil {
		t.Error(err)
	}
}

func TestScalarMultiplyDistributesOverAdd(t *testing.T) {
	multiplyDistributesOverAdd := func(x, y, z Scalar) bool {
		// Compute t1 = (x+y)*z
		var t1 Scalar
		t1.Add(&x, &y)
		t1.Multiply(&t1, &z)

		// Compute t2 = x*z + y*z
		var t2 Scalar
		var t3 Scalar
		t2.Multiply(&x, &z)
		t3.Multiply(&y, &z)
		t2.Add(&t2, &t3)

		reprT1, reprT2 := t1.Bytes(), t2.Bytes()

		return t1 == t2 && isReduced(reprT1) && isReduced(reprT2)
	}

	if err := quick.Check(multiplyDistributesOverAdd, quickCheckConfig(16)); err != nil {
		t.Error(err)
	}
}

func TestScalarMultiplyAgainstBig(t *testing.T) {
	f := func(x, y Scalar) bool {
		var z Scalar
		z.Multiply(&x, &y)
		want := new(big.Int).Mul(scalarToBig(&x), scalarToBig(&y))
		want.Mod(want, orderBig)
		return want.Cmp(scalarToBig(&z)) == 0 && isReduced(z.Bytes())
	}
	if err := quick.Check(f, quickCheckConfig(16)); err != nil {
		t.Error(err)
	}
}

func TestScalarMultiplyAdd(t *testing.T) {
	x := bigToScalar(t, big.NewInt(3))
	y := bigToScalar(t, big.NewInt(5))
	z := bigToScalar(t, big.NewInt(7))
	var got Scalar
	got.MultiplyAdd(x, y, z)
	if want := big.NewInt(22); want.Cmp(scalarToBig(&got)) != 0 {
		t.Errorf("MultiplyAdd: got %v, want %v", scalarToBig(&got), want)
	}
}

func TestScalarSignedRadix16(t *testing.T) {
	f := func(sc Scalar) bool {
		digits := sc.signedRadix16()
		acc := new(big.Int)
		base := big.NewInt(16)
		for i := len(digits) - 1; i >= 0; i-- {
			d := digits[i]
			if d < -8 || d > 7 {
				return false
			}
			acc.Mul(acc, base)
			acc.Add(acc, big.NewInt(int64(d)))
		}
		return acc.Cmp(scalarToBig(&sc)) == 0
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Error(err)
	}
}

func TestScalarNonAdjacentForm(t *testing.T) {
	f := func(sc Scalar) bool {
		const w = uint(5)
		naf := sc.nonAdjacentForm(w)
		acc := new(big.Int)
		bit := big.NewInt(1)
		for i := range naf {
			d := naf[i]
			if d != 0 {
				if d&1 == 0 || d >= 1<<(w-1) || d <= -(1<<(w-1)) {
					return false
				}
				acc.Add(acc, new(big.Int).Mul(bit, big.NewInt(int64(d))))
			}
			bit.Lsh(bit, 1)
		}
		return acc.Cmp(scalarToBig(&sc)) == 0
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Error(err)
	}
}

func TestScalarEqual(t *testing.T) {
	one := bigToScalar(t, big.NewInt(1))
	minusOne := bigToScalar(t, new(big.Int).Sub(orderBig, big.NewInt(1)))
	if one.Equal(minusOne) == 1 {
		t.Errorf("one.Equal(&minusOne) is true")
	}
	if minusOne.Equal(minusOne) == 0 {
		t.Errorf("minusOne.Equal(&minusOne) is false")
	}
}

// TestScalarEd448Vector checks that the scalar derived from the first RFC
// 8032 Ed448 test vector produces the expected encoded public key.
func TestScalarBaseMultVector(t *testing.T) {
	secret, _ := hex.DecodeString("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
	h := sha3.NewSHAKE256()
	h.Write(secret)
	digest := make([]byte, 114)
	h.Read(digest)

	s, err := new(Scalar).SetBytesWithClamping(digest[:57])
	if err != nil {
		t.Fatal(err)
	}
	p := new(Point).ScalarBaseMult(s)
	const want = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
	if got := hex.EncodeToString(p.Bytes()); got != want {
		t.Errorf("public key mismatch:\ngot  %s\nwant %s", got, want)
	}
}

func TestScalarEdgeValues(t *testing.T) {
	l := orderBig
	values := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		new(big.Int).Sub(l, big.NewInt(2)),
		new(big.Int).Sub(l, big.NewInt(1)),
	}
	for _, a := range values {
		sa := bigToScalar(t, a)
		for _, b := range values {
			sb := bigToScalar(t, b)

			var add, sub, mul Scalar
			add.Add(sa, sb)
			sub.Subtract(sa, sb)
			mul.Multiply(sa, sb)

			wantAdd := new(big.Int).Add(a, b)
			wantAdd.Mod(wantAdd, l)
			wantSub := new(big.Int).Sub(a, b)
			wantSub.Mod(wantSub, l)
			wantMul := new(big.Int).Mul(a, b)
			wantMul.Mod(wantMul, l)

			if scalarToBig(&add).Cmp(wantAdd) != 0 {
				t.Errorf("Add(%v, %v) = %v, want %v", a, b, scalarToBig(&add), wantAdd)
			}
			if scalarToBig(&sub).Cmp(wantSub) != 0 {
				t.Errorf("Subtract(%v, %v) = %v, want %v", a, b, scalarToBig(&sub), wantSub)
			}
			if scalarToBig(&mul).Cmp(wantMul) != 0 {
				t.Errorf("Multiply(%v, %v) = %v, want %v", a, b, scalarToBig(&mul), wantMul)
			}
		}
	}

	// Wide (912-bit) reduction edge cases.
	for _, fill := range []byte{0x00, 0x01, 0xff} {
		in := make([]byte, 114)
		for i := range in {
			in[i] = fill
		}
		want := bigIntFromLittleEndianBytes(in)
		want.Mod(want, l)
		var s Scalar
		if _, err := s.SetUniformBytes(in); err != nil {
			t.Fatal(err)
		}
		if scalarToBig(&s).Cmp(want) != 0 {
			t.Errorf("SetUniformBytes(fill=%#x) = %v, want %v", fill, scalarToBig(&s), want)
		}
	}

	// Clamping edge cases.
	for _, fill := range []byte{0x00, 0xff} {
		in := make([]byte, scalarSize)
		for i := range in {
			in[i] = fill
		}
		want := make([]byte, scalarSize)
		copy(want, in)
		want[0] &= 252
		want[scalarSize-2] |= 0x80
		want[scalarSize-1] = 0
		wantBig := bigIntFromLittleEndianBytes(want)
		wantBig.Mod(wantBig, l)
		var s Scalar
		if _, err := s.SetBytesWithClamping(in); err != nil {
			t.Fatal(err)
		}
		if scalarToBig(&s).Cmp(wantBig) != 0 {
			t.Errorf("SetBytesWithClamping(fill=%#x) = %v, want %v", fill, scalarToBig(&s), wantBig)
		}
	}
}
