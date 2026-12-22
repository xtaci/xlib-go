package ecdh

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

func TestX448BasepointTable(t *testing.T) {
	basepoint := [56]byte{5}
	var x, z field.Element
	x.SetBytes(basepoint[:])
	z.One()

	for s := 0; s < 448; s++ {
		var got, sum, diff, want field.Element
		got.SetBytes(x448BasepointTable[s*56 : (s+1)*56])
		sum.Add(&x, &z)
		diff.Subtract(&x, &z)
		diff.Invert(&diff)
		want.Multiply(&sum, &diff)
		if got.Equal(&want) != 1 {
			t.Fatalf("table entry %d does not match (x+1)/(x-1)", s)
		}
		x448Double(&x, &z)
	}
}

func TestX448ScalarBaseMult(t *testing.T) {
	basepoint := [56]byte{5}
	scalars := []string{
		"9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
		"1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
		"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	for range 32 {
		b := make([]byte, 56)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		scalars = append(scalars, hex.EncodeToString(b))
	}

	for _, s := range scalars {
		scalar, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 56)
		want := make([]byte, 56)
		x448ScalarBaseMult(got, scalar)
		x448ScalarMult(want, scalar, basepoint[:])
		if !bytes.Equal(got, want) {
			t.Errorf("x448ScalarBaseMult(%s) = %x, want %x", s, got, want)
		}
	}
}
