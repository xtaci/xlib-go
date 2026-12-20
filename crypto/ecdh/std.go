package ecdh

import (
	"crypto/ecdh"
	"fmt"
	"io"
)

type ecdhCurve struct {
	name  string
	curve ecdh.Curve
}

func (c *ecdhCurve) String() string {
	s, ok := c.curve.(fmt.Stringer)
	if !ok {
		return c.name
	}
	return s.String()
}

func (c *ecdhCurve) GenerateKey(r io.Reader) (*PrivateKey, error) {
	priv, err := c.curve.GenerateKey(r)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{
		curve: c,
		priv:  priv,
		pub: &PublicKey{
			curve: c,
			pub:   priv.PublicKey(),
		},
	}, nil
}

func (c *ecdhCurve) NewPrivateKey(key []byte) (*PrivateKey, error) {
	priv, err := c.curve.NewPrivateKey(key)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{
		curve: c,
		priv:  priv,
		pub: &PublicKey{
			curve: c,
			pub:   priv.PublicKey(),
		},
	}, nil
}

func (c *ecdhCurve) NewPublicKey(key []byte) (*PublicKey, error) {
	pub, err := c.curve.NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &PublicKey{
		curve: c,
		pub:   pub,
	}, nil
}

func (c *ecdhCurve) ecdh(local *PrivateKey, remote *PublicKey) ([]byte, error) {
	return local.priv.(*ecdh.PrivateKey).ECDH(remote.pub.(*ecdh.PublicKey))
}

// X25519 returns a [Curve] which implements the X25519 function over Curve25519
// (RFC 7748, Section 5).
//
// Multiple invocations of this function will return the same value, so it can
// be used for equality checks and switch statements.
func X25519() Curve { return x25519 }

var x25519 = &ecdhCurve{
	name:  "X25519",
	curve: ecdh.X25519(),
}

// P256 returns a [Curve] which implements NIST P-256 (FIPS 186-3, section D.2.3),
// also known as secp256r1 or prime256v1.
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func P256() Curve { return p256 }

var p256 = &ecdhCurve{
	name:  "P-256",
	curve: ecdh.P256(),
}

// P384 returns a [Curve] which implements NIST P-384 (FIPS 186-3, section D.2.4),
// also known as secp384r1.
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func P384() Curve { return p384 }

var p384 = &ecdhCurve{
	name:  "P-384",
	curve: ecdh.P384(),
}

// P521 returns a [Curve] which implements NIST P-521 (FIPS 186-3, section D.2.5),
// also known as secp521r1.
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func P521() Curve { return p521 }

var p521 = &ecdhCurve{
	name:  "P-521",
	curve: ecdh.P521(),
}
