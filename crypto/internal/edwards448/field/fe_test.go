// Copyright (c) 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"math/big"
	"math/bits"
	mathrand "math/rand"
	"reflect"
	"testing"
	"testing/quick"
)

func (v Element) String() string {
	return hex.EncodeToString(v.Bytes())
}

// quickCheckConfig returns a quick.Config that scales the max count by the
// given factor if the -short flag is not set.
func quickCheckConfig(slowScale int) *quick.Config {
	cfg := new(quick.Config)
	if !testing.Short() {
		cfg.MaxCountScale = float64(slowScale)
	}
	return cfg
}

func generateFieldElement(rand *mathrand.Rand) Element {
	const maskLow57Bits = (1 << 57) - 1
	return Element{
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
		rand.Uint64() & maskLow57Bits,
	}
}

// weirdLimbs can be combined to generate a range of edge-case field elements.
// 0 and -1 are intentionally more weighted, as they combine well.
var (
	weirdLimbs56 = []uint64{
		0, 0, 0, 0,
		1,
		(1 << 56) - 2,
		(1 << 56) - 1,
		0x55555555555555,
		0xaaaaaaaaaaaaaa,
		(1 << 56) - 20,
		(1 << 56) - 19,
		(1 << 56) - 1, (1 << 56) - 1,
		(1 << 56) - 1, (1 << 56) - 1,
	}
	weirdLimbs57 = []uint64{
		0, 0, 0, 0, 0, 0,
		1,
		(1 << 56) - 2,
		(1 << 56) - 1,
		0x55555555555555,
		0xaaaaaaaaaaaaaa,
		(1 << 56) - 20,
		(1 << 56) - 19,
		(1 << 56) - 1, (1 << 56) - 1,
		(1 << 56) - 1, (1 << 56) - 1,
		(1 << 56) - 1, (1 << 56) - 1,
		1 << 56,
		(1 << 56) + 1,
		(1 << 57) - 19,
		(1 << 57) - 1,
	}
)

func generateWeirdFieldElement(rand *mathrand.Rand) Element {
	return Element{
		weirdLimbs57[rand.Intn(len(weirdLimbs57))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
		weirdLimbs56[rand.Intn(len(weirdLimbs56))],
	}
}

func (Element) Generate(rand *mathrand.Rand, size int) reflect.Value {
	if rand.Intn(2) == 0 {
		return reflect.ValueOf(generateWeirdFieldElement(rand))
	}
	return reflect.ValueOf(generateFieldElement(rand))
}

// isInBounds returns whether the element is within the expected bit size bounds
// after a light reduction.
func isInBounds(x *Element) bool {
	return bits.Len64(x.l0) <= 57 &&
		bits.Len64(x.l1) <= 57 &&
		bits.Len64(x.l2) <= 57 &&
		bits.Len64(x.l3) <= 57 &&
		bits.Len64(x.l4) <= 57 &&
		bits.Len64(x.l5) <= 57 &&
		bits.Len64(x.l6) <= 57 &&
		bits.Len64(x.l7) <= 57
}

func TestMultiplyDistributesOverAdd(t *testing.T) {
	multiplyDistributesOverAdd := func(x, y, z Element) bool {
		// Compute t1 = (x+y)*z
		t1 := new(Element)
		t1.Add(&x, &y)
		t1.Multiply(t1, &z)

		// Compute t2 = x*z + y*z
		t2 := new(Element)
		t3 := new(Element)
		t2.Multiply(&x, &z)
		t3.Multiply(&y, &z)
		t2.Add(t2, t3)

		return t1.Equal(t2) == 1 && isInBounds(t1) && isInBounds(t2)
	}

	if err := quick.Check(multiplyDistributesOverAdd, quickCheckConfig(1024)); err != nil {
		t.Error(err)
	}
}

// TestMul64to128 covers the shared mul / addMul helpers. These are generic
// 128-bit arithmetic and do not depend on the field modulus, so the numeric
// expectations are unchanged from the 25519 version.
func TestMul64to128(t *testing.T) {
	a := uint64(5)
	b := uint64(5)
	r := mul(a, b)
	if r.lo != 0x19 || r.hi != 0 {
		t.Errorf("lo-range wide mult failed, got %d + %d*(2**64)", r.lo, r.hi)
	}

	a = uint64(18014398509481983) // 2^54 - 1
	b = uint64(18014398509481983) // 2^54 - 1
	r = mul(a, b)
	if r.lo != 0xff80000000000001 || r.hi != 0xfffffffffff {
		t.Errorf("hi-range wide mult failed, got %d + %d*(2**64)", r.lo, r.hi)
	}

	a = uint64(1125899906842661)
	b = uint64(2097155)
	r = mul(a, b)
	r = addMul(r, a, b)
	r = addMul(r, a, b)
	r = addMul(r, a, b)
	r = addMul(r, a, b)
	if r.lo != 16888498990613035 || r.hi != 640 {
		t.Errorf("wrong answer: %d + %d*(2**64)", r.lo, r.hi)
	}
}

func TestSetBytesRoundTrip(t *testing.T) {
	f1 := func(in [56]byte, fe Element) bool {
		fe.SetBytes(in[:])

		// 448 is byte-aligned: no high bit to mask, but inputs >= p will be
		// reduced by Bytes(). Since p is 2^224 + 1 short of 2^448, hitting
		// that range is virtually impossible for random 56-byte inputs.
		return bytes.Equal(in[:], fe.Bytes()) && isInBounds(&fe)
	}
	if err := quick.Check(f1, nil); err != nil {
		t.Errorf("failed bytes->FE->bytes round-trip: %v", err)
	}

	f2 := func(fe, r Element) bool {
		r.SetBytes(fe.Bytes())

		// Intentionally not using Equal not to go through Bytes again.
		// Calling reduce because both Generate and SetBytes can produce
		// non-canonical representations.
		fe.reduce()
		r.reduce()
		return fe == r
	}
	if err := quick.Check(f2, nil); err != nil {
		t.Errorf("failed FE->bytes->FE round-trip: %v", err)
	}

	// A couple of fixed vectors.
	for _, tt := range []struct {
		fe Element
		b  [56]byte
	}{
		{Element{}, [56]byte{}},
		{Element{1, 0, 0, 0, 0, 0, 0, 0}, [56]byte{1}},
	} {
		b := tt.fe.Bytes()
		fe, _ := new(Element).SetBytes(tt.b[:])
		if !bytes.Equal(b, tt.b[:]) || fe.Equal(&tt.fe) != 1 {
			t.Errorf("failed fixed roundtrip: %v", tt)
		}
	}
}

func swapEndianness(buf []byte) []byte {
	for i := 0; i < len(buf)/2; i++ {
		buf[i], buf[len(buf)-i-1] = buf[len(buf)-i-1], buf[i]
	}
	return buf
}

func TestBytesBigEquivalence(t *testing.T) {
	f1 := func(in [56]byte, fe, fe1 Element) bool {
		fe.SetBytes(in[:])

		b := new(big.Int).SetBytes(swapEndianness(in[:]))
		fe1.fromBig(b)

		if fe != fe1 {
			return false
		}

		buf := make([]byte, 56)
		buf = swapEndianness(fe1.toBig().FillBytes(buf))

		return bytes.Equal(fe.Bytes(), buf) && isInBounds(&fe) && isInBounds(&fe1)
	}
	if err := quick.Check(f1, nil); err != nil {
		t.Error(err)
	}
}

// fromBig sets v = n, and returns v. The bit length of n must not exceed 448.
func (v *Element) fromBig(n *big.Int) *Element {
	if n.BitLen() > 56*8 {
		panic("edwards448: invalid field element input size")
	}

	buf := make([]byte, 0, 56)
	for _, word := range n.Bits() {
		for i := 0; i < bits.UintSize; i += 8 {
			if len(buf) >= cap(buf) {
				break
			}
			buf = append(buf, byte(word))
			word >>= 8
		}
	}

	v.SetBytes(buf[:56])
	return v
}

func (v *Element) fromDecimal(s string) *Element {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("not a valid decimal: " + s)
	}
	return v.fromBig(n)
}

// toBig returns v as a big.Int.
func (v *Element) toBig() *big.Int {
	buf := v.Bytes()

	words := make([]big.Word, 56*8/bits.UintSize)
	for n := range words {
		for i := 0; i < bits.UintSize; i += 8 {
			if len(buf) == 0 {
				break
			}
			words[n] |= big.Word(buf[0]) << big.Word(i)
			buf = buf[1:]
		}
	}

	return new(big.Int).SetBits(words)
}

func TestFieldPrime(t *testing.T) {
	// p = 2^448 - 2^224 - 1, little-endian 56-byte encoding:
	//   bytes 0..27  = 0xFF
	//   byte 28      = 0xFE
	//   bytes 29..55 = 0xFF
	var pBytes [56]byte
	for i := range pBytes {
		pBytes[i] = 0xFF
	}
	pBytes[28] = 0xFE

	one := Element{1, 0, 0, 0, 0, 0, 0, 0}

	// SetBytes(p) should be ≡ 0 after reduce.
	p, _ := new(Element).SetBytes(pBytes[:])
	var sum Element
	sum.Add(p, &one)
	sum.reduce()
	if sum.Equal(&one) != 1 {
		t.Errorf("p + 1 ≠ 1 (p is not the modulus)")
	}
}

func TestSetBytesRoundTripEdgeCases(t *testing.T) {
	p := new(big.Int).Lsh(big.NewInt(1), 448)
	p.Sub(p, new(big.Int).Lsh(big.NewInt(1), 224))
	p.Sub(p, big.NewInt(1))

	values := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		new(big.Int).Sub(p, big.NewInt(1)),
		new(big.Int).Set(p),
		new(big.Int).Add(p, big.NewInt(1)),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), big.NewInt(1)),
	}
	for _, v := range values {
		le := swapEndianness(v.FillBytes(make([]byte, 56)))
		fe, err := new(Element).SetBytes(le)
		if err != nil {
			t.Fatalf("SetBytes(%v): %v", v, err)
		}
		want := new(big.Int).Mod(v, p)
		if got := fe.toBig(); got.Cmp(want) != 0 {
			t.Errorf("SetBytes(%v).toBig() = %v, want %v", v, got, want)
		}
	}
}

// Tests self-consistency between Multiply and Square.
func TestConsistency(t *testing.T) {
	var x Element
	var x2, x2sq Element

	x = Element{1, 1, 1, 1, 1, 1, 1, 1}
	x2.Multiply(&x, &x)
	x2sq.Square(&x)

	if x2 != x2sq {
		t.Fatalf("all ones failed\nmul: %x\nsqr: %x\n", x2, x2sq)
	}

	var bytes [56]byte

	_, err := io.ReadFull(rand.Reader, bytes[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.SetBytes(bytes[:]); err != nil {
		t.Fatal(err)
	}

	x2.Multiply(&x, &x)
	x2sq.Square(&x)

	if x2 != x2sq {
		t.Fatalf("random mismatch\nmul: %x\nsqr: %x\n", x2, x2sq)
	}
}

func TestEqual(t *testing.T) {
	x := Element{1, 1, 1, 1, 1, 1, 1, 1}
	y := Element{5, 4, 3, 2, 1, 1, 1, 1}

	eq := x.Equal(&x)
	if eq != 1 {
		t.Errorf("wrong about equality")
	}

	eq = x.Equal(&y)
	if eq != 0 {
		t.Errorf("wrong about inequality")
	}
}

func TestInvert(t *testing.T) {
	x := Element{1, 1, 1, 1, 1, 1, 1, 1}
	one := Element{1, 0, 0, 0, 0, 0, 0, 0}
	var xinv, r Element

	xinv.Invert(&x)
	r.Multiply(&x, &xinv)
	r.reduce()

	if one != r {
		t.Errorf("inversion identity failed, got: %x", r)
	}

	var bytes [56]byte

	_, err := io.ReadFull(rand.Reader, bytes[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.SetBytes(bytes[:]); err != nil {
		t.Fatal(err)
	}

	xinv.Invert(&x)
	r.Multiply(&x, &xinv)
	r.reduce()

	if one != r {
		t.Errorf("random inversion identity failed, got: %x for field element %x", r, x)
	}

	zero := Element{}
	x.Set(&zero)
	if xx := xinv.Invert(&x); xx != &xinv {
		t.Errorf("inverting zero did not return the receiver")
	} else if xinv.Equal(&zero) != 1 {
		t.Errorf("inverting zero did not return zero")
	}
}

func TestSelectSwap(t *testing.T) {
	a := Element{
		0x11111111111111, 0x22222222222222, 0x33333333333333, 0x44444444444444,
		0x55555555555555, 0x66666666666666, 0x77777777777777, 0x88888888888888,
	}
	b := Element{
		0xaaaaaaaaaaaaaa, 0xbbbbbbbbbbbbbb, 0xcccccccccccccc, 0xdddddddddddddd,
		0xeeeeeeeeeeeeee, 0xffffffffffffff, 0x01010101010101, 0x02020202020202,
	}

	var c, d Element

	c.Select(&a, &b, 1)
	d.Select(&a, &b, 0)

	if c.Equal(&a) != 1 || d.Equal(&b) != 1 {
		t.Errorf("Select failed")
	}

	c.Swap(&d, 0)

	if c.Equal(&a) != 1 || d.Equal(&b) != 1 {
		t.Errorf("Swap failed")
	}

	c.Swap(&d, 1)

	if c.Equal(&b) != 1 || d.Equal(&a) != 1 {
		t.Errorf("Swap failed")
	}
}

func TestMult32(t *testing.T) {
	mult32EquivalentToMul := func(x Element, y uint32) bool {
		t1 := new(Element)
		for range 100 {
			t1.Mult32(&x, y)
		}

		ty := new(Element)
		ty.l0 = uint64(y)

		t2 := new(Element)
		for range 100 {
			t2.Multiply(&x, ty)
		}

		return t1.Equal(t2) == 1 && isInBounds(t1) && isInBounds(t2)
	}

	if err := quick.Check(mult32EquivalentToMul, quickCheckConfig(1024)); err != nil {
		t.Error(err)
	}
}

// TestSqrtRatio verifies the SqrtRatio contract for the 448-bit field.
//
// Unlike 25519 (p ≡ 1 mod 4, where sqrt(-1) exists), the 448-bit prime is
// p ≡ 3 (mod 4), so -1 is a non-residue and there is no sqrtM1 constant.
// This changes the non-square branch: instead of scaling by sqrtM1, the
// 448 implementation returns r with r²·v = -u and wasSquare = 0.
func TestSqrtRatio(t *testing.T) {
	zero := make([]byte, 56)
	one := make([]byte, 56)
	one[0] = 1
	four := make([]byte, 56)
	four[0] = 4
	negOne := make([]byte, 56)
	for i := range negOne {
		negOne[i] = 0xff
	}
	negOne[0] = 0xfe
	negOne[28] = 0xfe // p - 1, where p = 2^448 - 2^224 - 1

	type test struct {
		name      string
		u, v      []byte
		wasSquare int
	}
	tests := []test{
		// 0/0 → (0, true): u = 0 is defined to return (0, TRUE)
		{"0/0", zero, zero, 1},
		// 0/1 → (0, true)
		{"0/1", zero, one, 1},
		// 1/0 → (0, false): v = 0 with u ≠ 0
		{"1/0", one, zero, 0},
		// 4/1 → (2, true)
		{"4/1", four, one, 1},
		// 1/4 → (inv(2), true)
		{"1/4", one, four, 1},
		// -1/1 is not a square because p ≡ 3 (mod 4).
		{"-1/1", negOne, one, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, _ := new(Element).SetBytes(tt.u)
			v, _ := new(Element).SetBytes(tt.v)
			r, wasSquare := new(Element).SqrtRatio(u, v)

			if wasSquare != tt.wasSquare {
				t.Fatalf("wasSquare = %d, want %d", wasSquare, tt.wasSquare)
			}

			// When v is zero the ratio is undefined unless u is also zero.
			// In both cases the returned root is zero; the identity below
			// only makes sense for a nonzero denominator.
			if v.Equal(new(Element)) == 1 {
				if r.Equal(new(Element)) != 1 {
					t.Errorf("r = %v, want zero when v is zero", r)
				}
				return
			}

			// Verify the mathematical relation: r²·v = u (if square) or
			// r²·v = -u (if not). Uses Equal which reduces both sides.
			r2 := new(Element).Square(r)
			r2v := new(Element).Multiply(r2, v)

			var target Element
			if wasSquare == 1 {
				target.Set(u)
			} else {
				target.Negate(u)
			}
			if r2v.Equal(&target) != 1 {
				t.Errorf("r²·v = %v, want %v", r2v, target)
			}
		})
	}
}

func TestSquareN(t *testing.T) {
	squareNMatchesRepeatSquare := func(x Element) bool {
		for _, n := range []int{1, 2, 5, 10, 15, 50, 120, 222, 223, 446} {
			got := new(Element).SquareN(&x, n)
			want := new(Element).Set(&x)
			for range n {
				want.Square(want)
			}
			if got.Equal(want) != 1 {
				t.Logf("SquareN(%d) mismatch", n)
				return false
			}
			if !isInBounds(got) {
				t.Logf("SquareN(%d) out of bounds", n)
				return false
			}
		}
		return true
	}

	if err := quick.Check(squareNMatchesRepeatSquare, quickCheckConfig(1024)); err != nil {
		t.Error(err)
	}
}

func TestFeMul(t *testing.T) {
	asmLikeGeneric := func(a, b Element) bool {
		a1 := a
		a2 := a
		b1 := b
		b2 := b

		feMulGeneric(&a1, &a1, &b1)
		feMul(&a2, &a2, &b2)

		if a1 != a2 || b1 != b2 {
			t.Logf("got: %#v,\nexpected: %#v", a1, a2)
			t.Logf("got: %#v,\nexpected: %#v", b1, b2)
		}

		return a1 == a2 && isInBounds(&a2) &&
			b1 == b2 && isInBounds(&b2)
	}

	if err := quick.Check(asmLikeGeneric, quickCheckConfig(1024)); err != nil {
		t.Error(err)
	}
}

func decodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
