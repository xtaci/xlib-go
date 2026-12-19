// Package mlkem implements the quantum-resistant key encapsulation method
// ML-KEM (formerly known as Kyber), as specified in [NIST FIPS 203].
//
// This package provides the ML-KEM-512 parameter set, exposed as
// [DecapsulationKey512] and [EncapsulationKey512]. Most applications should
// prefer ML-KEM-768, which is the recommended parameter set in FIPS 203 and
// is provided by the standard library's [crypto/mlkem] package. The standard
// library also provides ML-KEM-1024; it does not provide ML-KEM-512.
//
// For alternative implementations, see:
//   - github.com/emmansun/gmsm/mlkem — focuses on multi-architecture SIMD
//     assembly optimizations for performance.
//   - github.com/cloudflare/circl/kem/mlkem — a production-tested library
//     powering Cloudflare's edge network, providing ML-KEM-512, 768, and 1024
//     as separate subpackages. Its FIPS 140 validation status should be
//     verified independently if required for compliance.
//
// [NIST FIPS 203]: https://doi.org/10.6028/NIST.FIPS.203
package mlkem

import (
	"github.com/xtaci/xlib-go/crypto/internal/mlkem"
)

const (
	// SharedKeySize is the size of a shared key produced by ML-KEM.
	SharedKeySize = mlkem.SharedKeySize

	// SeedSize is the size of a seed used to generate a decapsulation key.
	SeedSize = mlkem.SeedSize

	// CiphertextSize512 is the size of a ciphertext produced by ML-KEM-512.
	CiphertextSize512 = mlkem.CiphertextSize512

	// EncapsulationKeySize512 is the size of an ML-KEM-512 encapsulation key.
	EncapsulationKeySize512 = mlkem.EncapsulationKeySize512
)

// DecapsulationKey512 is the secret key used to decapsulate a shared key
// from a ciphertext. It includes various precomputed values.
type DecapsulationKey512 struct {
	key *mlkem.DecapsulationKey512
}

// GenerateKey512 generates a new decapsulation key, drawing random bytes from
// a secure source. The decapsulation key must be kept secret.
func GenerateKey512() (*DecapsulationKey512, error) {
	key, err := mlkem.GenerateKey512()
	if err != nil {
		return nil, err
	}

	return &DecapsulationKey512{key}, nil
}

// NewDecapsulationKey512 expands a decapsulation key from a 64-byte seed in the
// "d || z" form. The seed must be uniformly random.
func NewDecapsulationKey512(seed []byte) (*DecapsulationKey512, error) {
	key, err := mlkem.NewDecapsulationKey512(seed)
	if err != nil {
		return nil, err
	}

	return &DecapsulationKey512{key}, nil
}

// Bytes returns the decapsulation key as a 64-byte seed in the "d || z" form.
//
// The decapsulation key must be kept secret.
func (dk *DecapsulationKey512) Bytes() []byte {
	return dk.key.Bytes()
}

// Decapsulate generates a shared key from a ciphertext and a decapsulation
// key. If the ciphertext is not the correct length, Decapsulate returns an
// error. A ciphertext that is the correct length but otherwise invalid will
// not return an error; instead, it will produce a shared key that does not
// match the sender's, according to FIPS 203.
//
// The shared key must be kept secret.
func (dk *DecapsulationKey512) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	return dk.key.Decapsulate(ciphertext)
}

// EncapsulationKey returns the public encapsulation key necessary to produce
// ciphertexts.
func (dk *DecapsulationKey512) EncapsulationKey() *EncapsulationKey512 {
	return &EncapsulationKey512{dk.key.EncapsulationKey()}
}

// An EncapsulationKey512 is the public key used to produce ciphertexts to be
// decapsulated by the corresponding DecapsulationKey512.
type EncapsulationKey512 struct {
	key *mlkem.EncapsulationKey512
}

// NewEncapsulationKey512 parses an encapsulation key from its encoded form. If
// the encapsulation key is not valid, NewEncapsulationKey512 returns an error.
func NewEncapsulationKey512(encapsulationKey []byte) (*EncapsulationKey512, error) {
	key, err := mlkem.NewEncapsulationKey512(encapsulationKey)
	if err != nil {
		return nil, err
	}

	return &EncapsulationKey512{key}, nil
}

// Bytes returns the encapsulation key as a byte slice.
func (ek *EncapsulationKey512) Bytes() []byte {
	return ek.key.Bytes()
}

// Encapsulate generates a shared key and an associated ciphertext from an
// encapsulation key, drawing random bytes from a secure source.
//
// The shared key must be kept secret.
//
// For testing, derandomized encapsulation is provided by the
// [crypto/mlkem/mlkemtest] package.
func (ek *EncapsulationKey512) Encapsulate() (sharedKey, ciphertext []byte) {
	return ek.key.Encapsulate()
}
