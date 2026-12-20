// Package ed448 implements the Ed448 signature algorithm.
//
// These functions are also compatible with the "Ed448" function defined in
// RFC 8032. However, unlike RFC 8032's formulation, this package's private key
// representation includes a public key suffix to make multiple signing
// operations with the same key more efficient. This package refers to the RFC
// 8032 private key as the "seed".
//
// Operations involving private keys are implemented using constant-time
// algorithms.
package ed448

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"strconv"

	"github.com/xtaci/xlib-go/crypto/internal/ed448"
)

const (
	// PublicKeySize is the size, in bytes, of public keys as used in this package.
	PublicKeySize = ed448.PublicKeySize
	// PrivateKeySize is the size, in bytes, of private keys as used in this package.
	PrivateKeySize = ed448.PrivateKeySize
	// SignatureSize is the size, in bytes, of signatures generated and verified by this package.
	SignatureSize = ed448.SignatureSize
	// SeedSize is the size, in bytes, of private key seeds. These are the private key representations used by RFC 8032.
	SeedSize = ed448.SeedSize
)

// PublicKey is the type of Ed448 public keys.
type PublicKey struct {
	pub *ed448.PublicKey
}

// Bytes returns the 57-byte encoding of pub.
func (pub *PublicKey) Bytes() []byte {
	return pub.pub.Bytes()
}

// Equal reports whether pub and x have the same value.
func (pub *PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(*PublicKey)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(pub.pub.Bytes(), xx.pub.Bytes()) == 1
}

// NewPublicKey parses a 57-byte Ed448 public key.
func NewPublicKey(pub []byte) (*PublicKey, error) {
	k, err := ed448.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &PublicKey{pub: k}, nil
}

// PrivateKey is the type of Ed448 private keys. It implements [crypto.Signer].
type PrivateKey struct {
	priv *ed448.PrivateKey
}

// Bytes returns the private key representation used by this package, which is
// the seed followed by the public key.
func (priv *PrivateKey) Bytes() []byte {
	return priv.priv.Bytes()
}

// Public returns the [PublicKey] corresponding to priv.
func (priv *PrivateKey) Public() crypto.PublicKey {
	return &PublicKey{pub: priv.priv.PublicKey()}
}

// Equal reports whether priv and x have the same value.
func (priv *PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(*PrivateKey)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(priv.Bytes(), xx.Bytes()) == 1
}

// Seed returns the private key seed corresponding to priv. It is provided for
// interoperability with RFC 8032. RFC 8032's private keys correspond to seeds
// in this package.
func (priv *PrivateKey) Seed() []byte {
	return priv.priv.Seed()
}

// Sign signs the given message with priv. rand is ignored and can be nil.
//
// opts must be an [*Options]. Its Context field selects the context string and
// its PreHash field selects the Ed448ph variant, in which case message must be
// the 64-byte SHAKE256 digest of the real message. Ed448 does not use a
// crypto.Hash, so crypto.Hash values are not accepted; Options.HashFunc
// returns zero for the unhashed variants and panics for PreHash.
func (priv *PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	preHash := false
	context := ""
	switch o := opts.(type) {
	case nil:
	case *Options:
		preHash = o.PreHash
		context = o.Context
	default:
		return nil, errors.New("ed448: expected *Options")
	}

	switch {
	case preHash: // Ed448ph
		return ed448.SignPH(priv.priv, message, context)
	case context != "": // Ed448ctx
		return ed448.SignCtx(priv.priv, message, context)
	default: // Ed448
		return ed448.Sign(priv.priv, message), nil
	}
}

// Options can be used with [PrivateKey.Sign] or [VerifyWithOptions]
// to select Ed448 variants.
type Options struct {
	// Context is an optional domain separation string for signing.
	// It can be at most 255 bytes in length.
	Context string

	// PreHash selects the Ed448ph variant. When true, message must be the
	// 64-byte SHAKE256 digest of the real message: SHAKE256(M, 64).
	PreHash bool
}

// HashFunc implements [crypto.SignerOpts].
//
// It returns zero for the unhashed variants. Ed448 does not take a
// crypto.Hash: the prehashed variant uses SHAKE256, which has no crypto.Hash
// value, so HashFunc panics when PreHash is set.
func (o *Options) HashFunc() crypto.Hash {
	if o == nil || !o.PreHash {
		return crypto.Hash(0)
	}

	panic("ed448: Options.HashFunc is not supported for PreHash; pass an *Options to Sign/Verify")
}

// GenerateKey generates a public/private key pair using entropy from rand.
// If rand is nil, [crypto/rand.Reader] will be used.
//
// The output of this function is deterministic, and equivalent to reading
// [SeedSize] bytes from rand, and passing them to [NewKeyFromSeed].
func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	if rand == nil {
		rand = cryptorand.Reader
	}

	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}

	privateKey := NewKeyFromSeed(seed)
	return privateKey.Public().(*PublicKey), privateKey, nil
}

// NewKeyFromSeed calculates a private key from a seed. It will panic if
// len(seed) is not [SeedSize]. This function is provided for interoperability
// with RFC 8032. RFC 8032's private keys correspond to seeds in this
// package.
func NewKeyFromSeed(seed []byte) *PrivateKey {
	k, err := ed448.NewPrivateKeyFromSeed(seed)
	if err != nil {
		// NewPrivateKeyFromSeed only returns an error if the seed length is incorrect.
		panic("ed448: bad seed length: " + strconv.Itoa(len(seed)))
	}
	return &PrivateKey{priv: k}
}

// Sign signs the message with privateKey and returns a signature.
func Sign(privateKey *PrivateKey, message []byte) []byte {
	// Outline the function body so that the returned signature can be
	// stack-allocated.
	signature := make([]byte, SignatureSize)
	sign(signature, privateKey, message)
	return signature
}

func sign(signature []byte, privateKey *PrivateKey, message []byte) {
	sig := ed448.Sign(privateKey.priv, message)
	copy(signature, sig)
}

// Verify reports whether sig is a valid signature of message by publicKey.
//
// The inputs are not considered confidential, and may leak through timing side
// channels, or if an attacker has control of part of the inputs.
func Verify(publicKey *PublicKey, message, sig []byte) bool {
	return VerifyWithOptions(publicKey, message, sig, &Options{}) == nil
}

// VerifyWithOptions reports whether sig is a valid signature of message by
// publicKey. A valid signature is indicated by returning a nil error.
//
// If opts.PreHash is true, the Ed448ph variant is used and message is expected
// to be the 64-byte SHAKE256 digest of the real message. Otherwise message is
// not hashed, as Ed448 performs two passes over messages to be signed.
//
// The inputs are not considered confidential, and may leak through timing side
// channels, or if an attacker has control of part of the inputs.
func VerifyWithOptions(publicKey *PublicKey, message, sig []byte, opts *Options) error {
	switch {
	case opts.PreHash: // Ed448ph
		return ed448.VerifyPH(publicKey.pub, message, sig, opts.Context)
	case opts.Context != "": // Ed448ctx
		return ed448.VerifyCtx(publicKey.pub, message, sig, opts.Context)
	default: // Ed448
		return ed448.Verify(publicKey.pub, message, sig)
	}
}
