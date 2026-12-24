// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards448

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"reflect"
	"testing"

	"github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

var B = NewGeneratorPoint()
var I = NewIdentityPoint()

func checkOnCurve(t *testing.T, points ...*Point) {
	t.Helper()
	for i, p := range points {
		var XX, YY, ZZ, ZZZZ field.Element
		XX.Square(&p.x)
		YY.Square(&p.y)
		ZZ.Square(&p.z)
		ZZZZ.Square(&ZZ)
		// x^2 + y^2 = 1 + dx^2y^2
		// (X/Z)^2 + (Y/Z)^2 = 1 + d(X/Z)^2(Y/Z)^2
		// (X^2 + Y^2)Z^2 = Z^4 + dX^2Y^2
		var lhs, rhs field.Element
		lhs.Add(&XX, &YY).Multiply(&lhs, &ZZ)
		rhs.Multiply(d, &XX).Multiply(&rhs, &YY).Add(&rhs, &ZZZZ)
		if lhs.Equal(&rhs) != 1 {
			t.Errorf("X, Y, and Z do not specify a point on the curve\nX = %v\nY = %v\nZ = %v", p.x, p.y, p.z)
		}
		// xy = T/Z
		lhs.Multiply(&p.x, &p.y)
		rhs.Multiply(&p.z, &p.t)
		if lhs.Equal(&rhs) != 1 {
			t.Errorf("point %d is not valid\nX = %v\nY = %v\nZ = %v", i, p.x, p.y, p.z)
		}
	}
}

func TestGenerator(t *testing.T) {
	// These are the coordinates of B from RFC 8032, Section 5.2, in
	// little-endian hex.
	x := "5ec00cc72ba826268e93008be1803b431165b62af71aae1264a4d3a324e36dea67170f477065149eda36bf22a6151d22ed0ded6bc670194f"
	y := "14fa30f25b790898adc8d74e2c13bdfdc4397ce61cffd33ad7c2a0051e9c78874098a36c7373ea4b62c7c9563720768824bcb66e71463f69"
	if got := hex.EncodeToString(B.x.Bytes()); got != x {
		t.Errorf("wrong B.x: got %s, expected %s", got, x)
	}
	if got := hex.EncodeToString(B.y.Bytes()); got != y {
		t.Errorf("wrong B.y: got %s, expected %s", got, y)
	}
	if B.z.Equal(feOne) != 1 {
		t.Errorf("wrong B.z: got %v, expected 1", B.z)
	}
	checkOnCurve(t, B)

	const bEnc = "14fa30f25b790898adc8d74e2c13bdfdc4397ce61cffd33ad7c2a0051e9c78874098a36c7373ea4b62c7c9563720768824bcb66e71463f6900"
	if got := hex.EncodeToString(B.Bytes()); got != bEnc {
		t.Errorf("wrong encoding of B: got %s, expected %s", got, bEnc)
	}
	if want := append([]byte{1}, make([]byte, 56)...); !bytes.Equal(I.Bytes(), want) {
		t.Errorf("wrong encoding of identity: %x", I.Bytes())
	}
}

func TestAddSubNegOnBasePoint(t *testing.T) {
	checkLhs, checkRhs := &Point{}, &Point{}

	checkLhs.Add(B, B)
	checkRhs.fromP1xP1(new(projP1xP1).Double(new(projP2).FromP3(B)))
	if checkLhs.Equal(checkRhs) != 1 {
		t.Error("B + B != [2]B")
	}
	checkOnCurve(t, checkLhs, checkRhs)

	checkLhs.Subtract(B, B)
	Bneg := new(Point).Negate(B)
	checkRhs.Add(B, Bneg)
	if checkLhs.Equal(checkRhs) != 1 {
		t.Error("B - B != B + (-B)")
	}
	if I.Equal(checkLhs) != 1 {
		t.Error("B - B != 0")
	}
	if I.Equal(checkRhs) != 1 {
		t.Error("B + (-B) != 0")
	}
	checkOnCurve(t, checkLhs, checkRhs, Bneg)

	// The identity is the additive identity.
	var p Point
	p.Add(B, I)
	if p.Equal(B) != 1 {
		t.Error("B + I != B")
	}
	p.Add(I, B)
	if p.Equal(B) != 1 {
		t.Error("I + B != B")
	}
}

func TestIdentity(t *testing.T) {
	if I.Equal(B) != 0 {
		t.Error("identity equals generator")
	}
	var p Point
	p.Add(I, I)
	if p.Equal(I) != 1 {
		t.Error("I + I != I")
	}
	p.fromP1xP1(new(projP1xP1).Double(new(projP2).FromP3(I)))
	if p.Equal(I) != 1 {
		t.Error("2I != I")
	}
	checkOnCurve(t, I, &p)
}

func TestComparable(t *testing.T) {
	if reflect.TypeFor[Point]().Comparable() {
		t.Error("Point is unexpectedly comparable")
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	points := []*Point{I, B, new(Point).Add(B, B)}
	for _, p := range points {
		enc := p.Bytes()
		if len(enc) != 57 {
			t.Fatalf("len(Bytes()) = %d, want 57", len(enc))
		}
		q, err := new(Point).SetBytes(enc)
		if err != nil {
			t.Fatalf("SetBytes: %v", err)
		}
		if p.Equal(q) != 1 {
			t.Fatal("round-trip mismatch")
		}
		if !bytes.Equal(q.Bytes(), enc) {
			t.Fatal("encoding is not canonical")
		}
		checkOnCurve(t, q)
	}
}

// TestRFC8032PublicKey decodes a public key from RFC 8032, Section 7.4.
func TestRFC8032PublicKey(t *testing.T) {
	const pub = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
	p, err := new(Point).SetBytes(decodeHexLocal(pub))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(p.Bytes()); got != pub {
		t.Errorf("re-encoding mismatch: got %s", got)
	}
	checkOnCurve(t, p)
}

func decodeHexLocal(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestInvalidEncodings(t *testing.T) {
	// Wrong lengths.
	for _, n := range []int{0, 32, 56, 58} {
		if _, err := new(Point).SetBytes(make([]byte, n)); err == nil {
			t.Errorf("SetBytes accepted %d-byte encoding", n)
		}
	}

	// Unused bits of the final octet must be zero.
	enc := B.Bytes()
	enc[56] |= 1
	if _, err := new(Point).SetBytes(enc); err == nil {
		t.Error("SetBytes accepted nonzero unused bits")
	}

	// y = p is not canonical.
	pBytes := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0}
	if _, err := new(Point).SetBytes(pBytes); err == nil {
		t.Error("SetBytes accepted y = p")
	}

	// Identity with the sign bit set (x = 0, x_0 = 1) is invalid per RFC 8032.
	id := I.Bytes()
	id[56] = 0x80
	if _, err := new(Point).SetBytes(id); err == nil {
		t.Error("SetBytes accepted x = 0 with sign bit set")
	}

	// An invalid y whose x^2 has no square root: y = 2 is not on the curve.
	y2 := make([]byte, 57)
	y2[0] = 2
	if _, err := new(Point).SetBytes(y2); err == nil {
		t.Error("SetBytes accepted a y-coordinate with no square root")
	}

	// y = p + 1 is equivalent to 1 modulo p but non-canonical, so it must
	// be rejected.
	pBig := new(big.Int).Lsh(big.NewInt(1), 448)
	pBig.Sub(pBig, new(big.Int).Lsh(big.NewInt(1), 224))
	pBig.Sub(pBig, big.NewInt(1))
	p1 := new(big.Int).Add(pBig, big.NewInt(1))
	nonCanon := make([]byte, 57)
	be := p1.Bytes()
	for i := range be {
		nonCanon[i] = be[len(be)-1-i]
	}
	if _, err := new(Point).SetBytes(nonCanon); err == nil {
		t.Error("SetBytes accepted non-canonical y = p + 1")
	}
}

func TestSelectAndCondNeg(t *testing.T) {
	var a, b, c, d projCached
	a.FromP3(B)
	b.FromP3(new(Point).Add(B, B))

	c.Select(&a, &b, 1)
	if c != a {
		t.Error("Select(a,b,1) != a")
	}
	d.Select(&a, &b, 0)
	if d != b {
		t.Error("Select(a,b,0) != b")
	}

	add := func(q *projCached) *Point {
		return new(Point).fromP1xP1(new(projP1xP1).Add(I, q))
	}
	c = b
	c.CondNeg(1)
	if add(&c).Equal(new(Point).Negate(add(&b))) != 1 {
		t.Error("CondNeg(1) did not negate")
	}
	c = b
	c.CondNeg(0)
	if c != b {
		t.Error("CondNeg(0) changed the point")
	}
}

func TestScalarMultPointsOnCurve(t *testing.T) {
	for i := 1; i < 20; i++ {
		s := bigToScalar(t, bigIntFromLittleEndianBytes([]byte{byte(i)}))
		var p, q Point
		p.ScalarMult(s, B)
		q.ScalarBaseMult(s)
		checkOnCurve(t, &p, &q)
		if p.Equal(&q) != 1 {
			t.Errorf("ScalarMult != ScalarBaseMult for %d", i)
		}
	}
}

func BenchmarkEncodingDecoding(b *testing.B) {
	p := new(Point).Set(B)
	for b.Loop() {
		buf := p.Bytes()
		_, err := p.SetBytes(buf)
		if err != nil {
			b.Fatal(err)
		}
	}
}
