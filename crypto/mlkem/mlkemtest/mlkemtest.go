// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package mlkemtest provides testing functions for the ML-KEM algorithm.
package mlkemtest

import (
	"errors"

	libmlkem "github.com/xtaci/xlib-go/crypto/internal/mlkem"
	"github.com/xtaci/xlib-go/crypto/mlkem"
)

// Encapsulate implements derandomized ML-KEM-512 encapsulation
// (ML-KEM.Encaps_internal from FIPS 203) using the provided encapsulation key
// ek and 32 bytes of randomness.
//
// It must only be used for known-answer tests.
func Encapsulate512(ek *mlkem.EncapsulationKey512, random []byte) (sharedKey, ciphertext []byte, err error) {
	if len(random) != 32 {
		return nil, nil, errors.New("mlkemtest: Encapsulate512: random must be 32 bytes")
	}
	k, err := libmlkem.NewEncapsulationKey512(ek.Bytes())
	if err != nil {
		return nil, nil, errors.New("mlkemtest: Encapsulate512: failed to reconstruct key: " + err.Error())
	}
	sharedKey, ciphertext = k.EncapsulateInternal((*[32]byte)(random))
	return sharedKey, ciphertext, nil
}
