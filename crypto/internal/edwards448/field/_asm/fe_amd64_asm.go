// Copyright (c) 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"fmt"
	"strconv"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"

	_ "github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

//go:generate go run . -out ../fe_amd64.s -stubs ../fe_amd64.go -pkg field

func main() {
	Package("github.com/xtaci/xlib-go/crypto/internal/edwards448/field")
	ConstraintExpr("!purego")
	feMul()
	feSquare()
	Generate()
}

type uint128 struct {
	name   string
	hi, lo GPVirtual
}

func (c uint128) String() string { return c.name }

const mask = (1 << 56) - 1

// feMul and feSquare use one level of Karatsuba multiplication, which takes 48
// limb products instead of 64. With t = 2^224, a = a0 + a1*t, b = b0 + b1*t and
// t^2 = t + 1 (mod p),
//
//	a * b = (L + H) + (M - L)*t
//
// where L = a0*b0, H = a1*b1 and M = (a0+a1)*(b0+b1). L, H and M have seven
// columns each. Folding the columns past the fourth the same way gives
//
//	r[k]   = L[k] + H[k] + M[k+4] - L[k+4]
//	r[k+4] = M[k] - L[k] + M[k+4] + H[k+4]
//
// which are the same eight columns that feMulGeneric computes, so its bounds
// apply here too.

func feMul() {
	TEXT("feMul", NOSPLIT, "func(out, a, b *Element)")
	Doc("feMul sets out = a * b. It works like feMulGeneric.")
	Pragma("noescape")

	a0, a1, as := loadHalves("a")
	b0, b1, bs := loadHalves("b")

	feColumns(
		func(op func(r uint128, x, y Op), r uint128, k int) { mulColumn(op, r, a0, b0, k) },
		func(op func(r uint128, x, y Op), r uint128, k int) { mulColumn(op, r, a1, b1, k) },
		func(op func(r uint128, x, y Op), r uint128, k int) { mulColumn(op, r, as, bs, k) },
	)
}

func feSquare() {
	TEXT("feSquare", NOSPLIT, "func(out, a *Element)")
	Doc("feSquare sets out = a * a. It works like feSquareGeneric.")
	Pragma("noescape")

	a0, a1, as := loadHalves("a")

	feColumns(
		func(op func(r uint128, x, y Op), r uint128, k int) { squareColumn(op, r, a0, k) },
		func(op func(r uint128, x, y Op), r uint128, k int) { squareColumn(op, r, a1, k) },
		func(op func(r uint128, x, y Op), r uint128, k int) { squareColumn(op, r, as, k) },
	)
}

// loadHalves returns the low limbs, the high limbs and their sums, which are
// stored on the stack.
func loadHalves(name string) (lo, hi, sum [4]Mem) {
	p := Mem{Base: Load(Param(name), GP64())}
	s := AllocLocal(4 * 8)
	for i := range 4 {
		lo[i] = p.Offset(i * 8)
		hi[i] = p.Offset((i + 4) * 8)
		sum[i] = s.Offset(i * 8)

		t := GP64()
		MOVQ(lo[i], t)
		ADDQ(hi[i], t)
		MOVQ(t, sum[i])
	}
	return
}

type column func(op func(r uint128, x, y Op), r uint128, k int)

// feColumns computes the eight columns from the ones of L, H and M, and stores
// the reduced result to out.
func feColumns(L, H, M column) {
	low := AllocLocal(8 * 8)
	carry := AllocLocal(8 * 8)

	maskReg := GP64()
	MOVQ(Imm(mask), maskReg)

	for k := range 4 {
		lo := uint128{"r" + strconv.Itoa(k), GP64(), GP64()}
		hi := uint128{"r" + strconv.Itoa(k+4), GP64(), GP64()}
		l := uint128{"l" + strconv.Itoa(k), GP64(), GP64()}

		zero128(l)
		L(addMul64, l, k)

		zero128(lo)
		if k < 3 {
			M(addMul64, lo, k+4)
		}
		mov128(lo, hi)
		if k < 3 {
			L(subMul64, lo, k+4)
			H(addMul64, hi, k+4)
		}
		add128(l, lo)
		sub128(l, hi)
		H(addMul64, lo, k)
		M(addMul64, hi, k)

		for i, r := range []uint128{lo, hi} {
			Comment(fmt.Sprintf("Split %s", r))
			SHLQ(Imm(8), r.lo, r.hi)
			ANDQ(maskReg, r.lo)
			MOVQ(r.lo, low.Offset((k+4*i)*8))
			MOVQ(r.hi, carry.Offset((k+4*i)*8))
		}
	}

	Comment("First reduction chain")
	var r [8]GPVirtual
	for i := range r {
		r[i] = GP64()
		MOVQ(low.Offset(i*8), r[i])
		ADDQ(carry.Offset((i+7)%8*8), r[i])
	}
	ADDQ(carry.Offset(7*8), r[4])

	Comment("Second reduction chain")
	c7 := GP64()
	MOVQ(r[7], c7)
	SHRQ(Imm(56), c7)
	for i := 7; i > 0; i-- {
		c := GP64()
		MOVQ(r[i-1], c)
		SHRQ(Imm(56), c)
		ANDQ(maskReg, r[i])
		ADDQ(c, r[i])
	}
	ANDQ(maskReg, r[0])
	ADDQ(c7, r[0])
	ADDQ(c7, r[4])

	Comment("Store output")
	out := Mem{Base: Load(Param("out"), GP64())}
	for i := range r {
		MOVQ(r[i], out.Offset(i*8))
	}

	RET()
}

// mulColumn accumulates column k of x * y.
func mulColumn(op func(r uint128, x, y Op), r uint128, x, y [4]Mem, k int) {
	for i := max(0, k-3); i <= min(k, 3); i++ {
		MOVQ(x[i], RAX)
		op(r, RAX, y[k-i])
	}
}

// squareColumn accumulates column k of x * x.
func squareColumn(op func(r uint128, x, y Op), r uint128, x [4]Mem, k int) {
	for i := max(0, k-3); i <= k-i; i++ {
		MOVQ(x[i], RAX)
		if i != k-i {
			ADDQ(RAX, RAX)
		}
		op(r, RAX, x[k-i])
	}
}

func zero128(r uint128) {
	XORQ(r.lo, r.lo)
	XORQ(r.hi, r.hi)
}

func mov128(x, r uint128) {
	MOVQ(x.lo, r.lo)
	MOVQ(x.hi, r.hi)
}

func add128(x, r uint128) {
	ADDQ(x.lo, r.lo)
	ADCQ(x.hi, r.hi)
}

func sub128(x, r uint128) {
	SUBQ(x.lo, r.lo)
	SBBQ(x.hi, r.hi)
}

// addMul64 sets r to r + x * y. x must be RAX.
func addMul64(r uint128, x, y Op) {
	Comment(fmt.Sprintf("%s += x*y", r))
	MULQ(y) // RDX, RAX = RAX * y
	ADDQ(RAX, r.lo)
	ADCQ(RDX, r.hi)
}

// subMul64 sets r to r - x * y. x must be RAX.
func subMul64(r uint128, x, y Op) {
	Comment(fmt.Sprintf("%s -= x*y", r))
	MULQ(y) // RDX, RAX = RAX * y
	SUBQ(RAX, r.lo)
	SBBQ(RDX, r.hi)
}
