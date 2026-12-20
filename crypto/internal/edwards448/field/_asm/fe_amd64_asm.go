// Copyright (c) 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"fmt"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/gotypes"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"

	_ "github.com/xtaci/xlib-go/crypto/internal/edwards448/field"
)

//go:generate go run . -out ../fe_amd64.s -stubs ../fe_amd64.go -pkg field

func main() {
	Package("github.com/xtaci/xlib-go/crypto/internal/edwards448/field")
	ConstraintExpr("!purego")
	feMul()
	Generate()
}

type namedComponent struct {
	Component
	name string
}

func (c namedComponent) String() string { return c.name }

type uint128 struct {
	name   string
	hi, lo GPVirtual
}

func (c uint128) String() string { return c.name }

type term struct {
	scale int
	a, b  namedComponent
}

func componentNamed(c Component, name string) namedComponent {
	return namedComponent{c, name}
}

func feMul() {
	TEXT("feMul", NOSPLIT, "func(out, a, b *Element)")
	Doc("feMul sets out = a * b. It works like feMulGeneric.")
	Pragma("noescape")

	a := Dereference(Param("a"))
	b := Dereference(Param("b"))
	var av, bv [8]namedComponent
	for i := range av {
		n := fmt.Sprintf("l%d", i)
		av[i] = componentNamed(a.Field(n), fmt.Sprintf("a%d", i))
		bv[i] = componentNamed(b.Field(n), fmt.Sprintf("b%d", i))
	}

	// Compute the eight columns of the 8x8 limb product. Terms past column 7
	// are folded back using 2^448 = 2^224 + 1. For column s >= 8:
	//
	//   s = 8..11:  2^s = 2^(s-8) + 2^(s-4)
	//   s = 12..14: 2^s = 2^(s-12) + 2*2^(s-8)
	//
	// This is the same expansion as feMulGeneric.
	var cols [8][]term
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			s := i + j
			t := term{1, av[i], bv[j]}
			switch {
			case s < 8:
				cols[s] = append(cols[s], t)
			case s < 12:
				cols[s-8] = append(cols[s-8], t)
				cols[s-4] = append(cols[s-4], t)
			default:
				t.scale = 2
				cols[s-8] = append(cols[s-8], t)
				t.scale = 1
				cols[s-12] = append(cols[s-12], t)
			}
		}
	}

	const (
		columnSize = 16
		limbSize   = 8
		mask       = (1 << 56) - 1
	)

	// Eight 128-bit accumulators would need sixteen registers. avo's
	// allocator does not spill, so accumulate one column in two registers
	// and store it to a stack local instead.
	raw := AllocLocal(8 * columnSize)
	for i, terms := range cols {
		emitColumn(raw.Offset(i*columnSize), fmt.Sprintf("r%d", i), terms)
	}

	Comment("First reduction: fold the carries back with 2^448 = 2^224 + 1.")
	carry := AllocLocal(8 * limbSize)
	for i := 0; i < 8; i++ {
		lo, hi := GP64(), GP64()
		MOVQ(raw.Offset(i*columnSize), lo)
		MOVQ(raw.Offset(i*columnSize+8), hi)
		SHLQ(Imm(8), hi)
		SHRQ(Imm(56), lo)
		ORQ(lo, hi)
		MOVQ(hi, carry.Offset(i*limbSize))
	}

	maskReg := GP64()
	MOVQ(Imm(mask), maskReg)

	rr := AllocLocal(8 * limbSize)
	for i := 0; i < 8; i++ {
		t := GP64()
		MOVQ(raw.Offset(i*columnSize), t)
		ANDQ(maskReg, t)
		switch i {
		case 0:
			ADDQ(carry.Offset(7*limbSize), t)
		case 4:
			ADDQ(carry.Offset(3*limbSize), t)
			ADDQ(carry.Offset(7*limbSize), t)
		default:
			ADDQ(carry.Offset((i-1)*limbSize), t)
		}
		MOVQ(t, rr.Offset(i*limbSize))
	}

	Comment("Second reduction: propagate the remaining carries.")
	finalCarry := AllocLocal(8 * limbSize)
	for i := 0; i < 8; i++ {
		t := GP64()
		MOVQ(rr.Offset(i*limbSize), t)
		SHRQ(Imm(56), t)
		MOVQ(t, finalCarry.Offset(i*limbSize))
	}

	out := Dereference(Param("out"))
	for i := 0; i < 8; i++ {
		t := GP64()
		MOVQ(rr.Offset(i*limbSize), t)
		ANDQ(maskReg, t)
		switch i {
		case 0:
			ADDQ(finalCarry.Offset(7*limbSize), t)
		case 4:
			ADDQ(finalCarry.Offset(3*limbSize), t)
			ADDQ(finalCarry.Offset(7*limbSize), t)
		default:
			ADDQ(finalCarry.Offset((i-1)*limbSize), t)
		}
		Store(t, out.Field(fmt.Sprintf("l%d", i)))
	}

	RET()
}

// emitColumn computes one column into a 128-bit stack slot.
func emitColumn(dst Mem, name string, terms []term) {
	r := uint128{name, GP64(), GP64()}
	for i, t := range terms {
		if i == 0 {
			mul64(r, t.scale, t.a, t.b)
		} else {
			addMul64(r, uint64(t.scale), t.a, t.b)
		}
	}
	MOVQ(r.lo, dst)
	MOVQ(r.hi, dst.Offset(8))
}

// mul64 sets r to i * aX * bX.
func mul64(r uint128, i int, aX, bX namedComponent) {
	switch i {
	case 1:
		Comment(fmt.Sprintf("%s = %s×%s", r, aX, bX))
		Load(aX, RAX)
	case 2:
		Comment(fmt.Sprintf("%s = 2×%s×%s", r, aX, bX))
		Load(aX, RAX)
		SHLQ(Imm(1), RAX)
	default:
		panic("unsupported i value")
	}
	MULQ(mustAddr(bX)) // RDX, RAX = RAX * bX
	MOVQ(RAX, r.lo)
	MOVQ(RDX, r.hi)
}

// addMul64 sets r to r + i * aX * bX.
func addMul64(r uint128, i uint64, aX, bX namedComponent) {
	switch i {
	case 1:
		Comment(fmt.Sprintf("%s += %s×%s", r, aX, bX))
		Load(aX, RAX)
	case 2:
		Comment(fmt.Sprintf("%s += 2×%s×%s", r, aX, bX))
		Load(aX, RAX)
		SHLQ(U8(1), RAX)
	default:
		Comment(fmt.Sprintf("%s += %d×%s×%s", r, i, aX, bX))
		IMUL3Q(Imm(i), Load(aX, GP64()), RAX)
	}
	MULQ(mustAddr(bX)) // RDX, RAX = RAX * bX
	ADDQ(RAX, r.lo)
	ADCQ(RDX, r.hi)
}

func mustAddr(c Component) Op {
	b, err := c.Resolve()
	if err != nil {
		panic(err)
	}
	return b.Addr
}
