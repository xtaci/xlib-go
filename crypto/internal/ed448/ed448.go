// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ed448

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"strconv"
	"sync"

	"github.com/xtaci/xlib-go/crypto/internal/edwards448"
)

const (
	SeedSize       = 57
	PublicKeySize  = 57
	PrivateKeySize = SeedSize + PublicKeySize
	SignatureSize  = 114
	digestSize     = 114
	phDigestSize   = 64
)

type PrivateKey struct {
	seed   [SeedSize]byte
	pub    *PublicKey
	s      edwards448.Scalar
	prefix [digestSize - SeedSize]byte
}

func (priv *PrivateKey) Bytes() []byte {
	k := make([]byte, 0, PrivateKeySize)
	k = append(k, priv.seed[:]...)
	k = append(k, priv.pub.aBytes[:]...)
	return k
}

func (priv *PrivateKey) Seed() []byte {
	seed := priv.seed
	return seed[:]
}

func (priv *PrivateKey) PublicKey() *PublicKey {
	return priv.pub
}

type PublicKey struct {
	a      edwards448.Point
	aBytes [PublicKeySize]byte

	failed   bool
	initOnce sync.Once
}

func (pub *PublicKey) Bytes() []byte {
	a := pub.aBytes
	return a[:]
}

// init decompresses pub.aBytes into pub.a. It is called at most once through
// pub.initOnce, the first time the point is actually needed.
func (pub *PublicKey) init() {
	_, err := pub.a.SetBytes(pub.aBytes[:])
	pub.failed = err != nil
}

// GenerateKey generates a new Ed448 private key pair.
func GenerateKey() (*PrivateKey, error) {
	priv := &PrivateKey{}
	return generateKey(priv)
}

func generateKey(priv *PrivateKey) (*PrivateKey, error) {
	if _, err := rand.Read(priv.seed[:]); err != nil {
		return nil, err
	}
	precomputePrivateKey(priv)
	return priv, nil
}

func NewPrivateKeyFromSeed(seed []byte) (*PrivateKey, error) {
	priv := &PrivateKey{}
	return newPrivateKeyFromSeed(priv, seed)
}

func newPrivateKeyFromSeed(priv *PrivateKey, seed []byte) (*PrivateKey, error) {
	if l := len(seed); l != SeedSize {
		return nil, errors.New("ed448: bad seed length: " + strconv.Itoa(l))
	}
	copy(priv.seed[:], seed)
	precomputePrivateKey(priv)
	return priv, nil
}

func precomputePrivateKey(priv *PrivateKey) {
	// h = SHAKE256(seed, 114)
	var h [digestSize]byte
	hs := sha3.NewSHAKE256()
	hs.Write(priv.seed[:])
	hs.Read(h[:])

	s, err := priv.s.SetBytesWithClamping(h[:SeedSize])
	if err != nil {
		panic("ed448: internal error: setting scalar failed")
	}
	A := (&edwards448.Point{}).ScalarBaseMult(s)
	pub := new(PublicKey)
	copy(pub.aBytes[:], A.Bytes())
	pub.initOnce.Do(func() { pub.a = *A })
	priv.pub = pub

	copy(priv.prefix[:], h[SeedSize:])
}

func NewPrivateKey(priv []byte) (*PrivateKey, error) {
	p := &PrivateKey{}
	return newPrivateKey(p, priv)
}

func newPrivateKey(priv *PrivateKey, privBytes []byte) (*PrivateKey, error) {
	if l := len(privBytes); l != PrivateKeySize {
		return nil, errors.New("ed448: bad private key length: " + strconv.Itoa(l))
	}

	copy(priv.seed[:], privBytes[:SeedSize])

	var h [digestSize]byte
	hs := sha3.NewSHAKE256()
	hs.Write(priv.seed[:])
	hs.Read(h[:])

	if _, err := priv.s.SetBytesWithClamping(h[:SeedSize]); err != nil {
		panic("ed448: internal error: setting scalar failed")
	}
	// Note that we are not decompressing the public key point here,
	// because it takes > 20% of the time of a signature generation.
	// Signing doesn't use it as a point anyway.
	pub := new(PublicKey)
	copy(pub.aBytes[:], privBytes[SeedSize:])
	priv.pub = pub

	copy(priv.prefix[:], h[SeedSize:])

	return priv, nil
}

func NewPublicKey(pub []byte) (*PublicKey, error) {
	p := &PublicKey{}
	return newPublicKey(p, pub)
}

func newPublicKey(pub *PublicKey, pubBytes []byte) (*PublicKey, error) {
	if l := len(pubBytes); l != PublicKeySize {
		return nil, errors.New("ed448: bad public key length: " + strconv.Itoa(l))
	}
	copy(pub.aBytes[:], pubBytes)
	return pub, nil
}

// Domain separation prefixes used to disambiguate Ed448/Ed448ph/Ed448ctx.
// See RFC 8032, Section 2 and Section 5.1.
const (
	// domPrefixPure is dom4(phflag=0) for pure Ed448.
	domPrefixPure = "SigEd448\x00"
	// domPrefixPh is dom4(phflag=1) for Ed448ph. It must be followed by the
	// uint8-length prefixed context.
	domPrefixPh = "SigEd448\x01"
	// domPrefixCtx is dom4(phflag=0) for Ed448 with a context. It must be
	// followed by the uint8-length prefixed context.
	domPrefixCtx = "SigEd448\x00"
)

func Sign(priv *PrivateKey, message []byte) []byte {
	// Outline the function body so that the returned signature can be
	// stack-allocated.
	signature := make([]byte, SignatureSize)
	return sign(signature, priv, message)
}

func sign(signature []byte, priv *PrivateKey, message []byte) []byte {
	return signWithDom(signature, priv, message, domPrefixPure, "")
}

func SignPH(priv *PrivateKey, message []byte, context string) ([]byte, error) {
	// Outline the function body so that the returned signature can be
	// stack-allocated.
	signature := make([]byte, SignatureSize)
	return signPH(signature, priv, message, context)
}

func signPH(signature []byte, priv *PrivateKey, message []byte, context string) ([]byte, error) {
	if l := len(message); l != phDigestSize {
		return nil, errors.New("ed448: bad Ed448ph message hash length: " + strconv.Itoa(l))
	}
	if l := len(context); l > 255 {
		return nil, errors.New("ed448: bad Ed448ph context length: " + strconv.Itoa(l))
	}
	return signWithDom(signature, priv, message, domPrefixPh, context), nil
}

func SignCtx(priv *PrivateKey, message []byte, context string) ([]byte, error) {
	// Outline the function body so that the returned signature can be
	// stack-allocated.
	signature := make([]byte, SignatureSize)
	return signCtx(signature, priv, message, context)
}

func signCtx(signature []byte, priv *PrivateKey, message []byte, context string) ([]byte, error) {
	// Note that per RFC 8032, Section 5.1, the context SHOULD NOT be empty.
	if l := len(context); l > 255 {
		return nil, errors.New("ed448: bad Ed448ctx context length: " + strconv.Itoa(l))
	}
	return signWithDom(signature, priv, message, domPrefixCtx, context), nil
}

func signWithDom(signature []byte, priv *PrivateKey, message []byte, domPrefix, context string) []byte {
	// r = SHAKE256(dom4(phflag, context) || prefix || PH(M), 114)
	mh := sha3.NewSHAKE256()
	mh.Write([]byte(domPrefix))
	mh.Write([]byte{byte(len(context))})
	mh.Write([]byte(context))
	mh.Write(priv.prefix[:])
	mh.Write(message)
	var messageDigest [digestSize]byte
	mh.Read(messageDigest[:])
	r, err := edwards448.NewScalar().SetUniformBytes(messageDigest[:])
	if err != nil {
		panic("ed448: internal error: setting scalar failed")
	}

	R := (&edwards448.Point{}).ScalarBaseMult(r)

	// k = SHAKE256(dom4(phflag, context) || R || A || PH(M), 114)
	kh := sha3.NewSHAKE256()
	kh.Write([]byte(domPrefix))
	kh.Write([]byte{byte(len(context))})
	kh.Write([]byte(context))
	kh.Write(R.Bytes())
	kh.Write(priv.pub.aBytes[:])
	kh.Write(message)
	var hramDigest [digestSize]byte
	kh.Read(hramDigest[:])
	k, err := edwards448.NewScalar().SetUniformBytes(hramDigest[:])
	if err != nil {
		panic("ed448: internal error: setting scalar failed")
	}

	S := edwards448.NewScalar().MultiplyAdd(k, &priv.s, r)

	copy(signature[:SeedSize], R.Bytes())
	copy(signature[SeedSize:], S.Bytes())

	return signature
}

func Verify(pub *PublicKey, message, sig []byte) error {
	return verify(pub, message, sig)
}

func verify(pub *PublicKey, message, sig []byte) error {
	return verifyWithDom(pub, message, sig, domPrefixPure, "")
}

func VerifyPH(pub *PublicKey, message []byte, sig []byte, context string) error {
	if l := len(message); l != phDigestSize {
		return errors.New("ed448: bad Ed448ph message hash length: " + strconv.Itoa(l))
	}
	if l := len(context); l > 255 {
		return errors.New("ed448: bad Ed448ph context length: " + strconv.Itoa(l))
	}
	return verifyWithDom(pub, message, sig, domPrefixPh, context)
}

func VerifyCtx(pub *PublicKey, message []byte, sig []byte, context string) error {
	if l := len(context); l > 255 {
		return errors.New("ed448: bad Ed448ctx context length: " + strconv.Itoa(l))
	}
	return verifyWithDom(pub, message, sig, domPrefixCtx, context)
}

func verifyWithDom(pub *PublicKey, message, sig []byte, domPrefix, context string) error {
	if l := len(sig); l != SignatureSize {
		return errors.New("ed448: bad signature length: " + strconv.Itoa(l))
	}

	pub.initOnce.Do(pub.init)
	if pub.failed {
		return errors.New("ed448: bad public key")
	}

	kh := sha3.NewSHAKE256()
	kh.Write([]byte(domPrefix))
	kh.Write([]byte{byte(len(context))})
	kh.Write([]byte(context))
	kh.Write(sig[:SeedSize])
	kh.Write(pub.aBytes[:])
	kh.Write(message)
	var hramDigest [digestSize]byte
	kh.Read(hramDigest[:])
	k, err := edwards448.NewScalar().SetUniformBytes(hramDigest[:])
	if err != nil {
		panic("ed448: internal error: setting scalar failed")
	}

	S, err := edwards448.NewScalar().SetCanonicalBytes(sig[SeedSize:])
	if err != nil {
		return errors.New("ed448: invalid signature")
	}

	// [S]B = R + [k]A --> [k](-A) + [S]B = R
	minusA := (&edwards448.Point{}).Negate(&pub.a)
	R := (&edwards448.Point{}).VarTimeDoubleScalarBaseMult(k, minusA, S)

	if !bytes.Equal(sig[:SeedSize], R.Bytes()) {
		return errors.New("ed448: invalid signature")
	}
	return nil
}
