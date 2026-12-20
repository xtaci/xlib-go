// Package edwards448 implements group logic for the untwisted Edwards curve
//
//	x^2 + y^2 = 1 + d*x^2*y^2
//
// over GF(2^448 - 2^224 - 1) with d = -39081, also known as Ed448-Goldilocks.
// This is the curve used by the Ed448 signature scheme specified in RFC 8032,
// Section 5.2.
//
// Most users don't need this package, and should instead use a higher-level
// Ed448 package for signatures or key agreement.
package edwards448
