package crypto

import "crypto"

// PublicKey represents a public key using an unspecified algorithm.
type PublicKey interface {
	Equal(x crypto.PublicKey) bool
}

// PrivateKey represents a private key using an unspecified algorithm.
type PrivateKey interface {
	Public() crypto.PublicKey
	Equal(x crypto.PrivateKey) bool
}
