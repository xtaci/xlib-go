package ecdh

import (
	"io"

	"github.com/xtaci/xlib-go/crypto/internal/dh"
	"github.com/xtaci/xlib-go/crypto/internal/dh/ecdh"
)

// X448 returns a [Curve] which implements the X448 function over Curve448
// (RFC 7748, Section 5).
//
// Multiple invocations of this function will return the same value, so it can
// be used for equality checks and switch statements.
func X448() Curve { return x448 }

var x448 = &x448Curve{}

type x448Curve struct{}

func (c *x448Curve) String() string {
	return ecdh.X448().String()
}

func (c *x448Curve) GenerateKey(r io.Reader) (*PrivateKey, error) {
	priv, err := ecdh.X448().GenerateKey(r)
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

func (c *x448Curve) NewPrivateKey(key []byte) (*PrivateKey, error) {
	priv, err := ecdh.X448().NewPrivateKey(key)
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

func (c *x448Curve) NewPublicKey(key []byte) (*PublicKey, error) {
	pub, err := ecdh.X448().NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &PublicKey{
		curve: c,
		pub:   pub,
	}, nil
}

func (c *x448Curve) ecdh(local *PrivateKey, remote *PublicKey) ([]byte, error) {
	return local.priv.(*dh.PrivateKey).DH(remote.pub.(*dh.PublicKey))
}
