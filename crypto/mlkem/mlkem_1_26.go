//go:build go1.26

package mlkem

import "crypto"

// Encapsulator returns the encapsulation key, like
// [DecapsulationKey512.EncapsulationKey].
//
// It implements [crypto.Decapsulator].
func (dk *DecapsulationKey512) Encapsulator() crypto.Encapsulator {
	return dk.EncapsulationKey()
}

var _ crypto.Decapsulator = (*DecapsulationKey512)(nil)
