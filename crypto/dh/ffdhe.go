package dh

import (
	"io"

	"github.com/xtaci/xlib-go/crypto/internal/dh"
	"github.com/xtaci/xlib-go/crypto/internal/dh/ffdh"
)

type ffdheGroup struct {
	ffdhe *ffdh.FFDHE
}

func (group *ffdheGroup) String() string {
	return group.ffdhe.String()
}

func (group *ffdheGroup) GenerateKey(r io.Reader) (*PrivateKey, error) {
	priv, err := group.ffdhe.GenerateKey(r)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{
		group: group,
		priv:  priv,
		pub: &PublicKey{
			group: group,
			pub:   priv.PublicKey(),
		},
	}, nil
}

func (group *ffdheGroup) NewPrivateKey(key []byte) (*PrivateKey, error) {
	priv, err := group.ffdhe.NewPrivateKey(key)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{
		group: group,
		priv:  priv,
		pub: &PublicKey{
			group: group,
			pub:   priv.PublicKey(),
		},
	}, nil
}

func (group *ffdheGroup) NewPublicKey(key []byte) (*PublicKey, error) {
	pub, err := group.ffdhe.NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &PublicKey{
		group: group,
		pub:   pub,
	}, nil
}

func (group *ffdheGroup) dh(local *PrivateKey, remote *PublicKey) ([]byte, error) {
	return local.priv.(*dh.PrivateKey).DH(remote.pub.(*dh.PublicKey))
}

// FFDHE2048 returns a [Group] which implements ffdhe2048 (RFC 7919, Appendix.A.1).
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func FFDHE2048() Group { return ffdhe2048 }

var ffdhe2048 = &ffdheGroup{
	ffdhe: ffdh.FFDHE2048(),
}

// FFDHE3072 returns a [Group] which implements ffdhe3072 (RFC 7919, Appendix.A.2).
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func FFDHE3072() Group { return ffdhe3072 }

var ffdhe3072 = &ffdheGroup{
	ffdhe: ffdh.FFDHE3072(),
}

// FFDHE4096 returns a [Group] which implements ffdhe4096 (RFC 7919, Appendix.A.3).
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func FFDHE4096() Group { return ffdhe4096 }

var ffdhe4096 = &ffdheGroup{
	ffdhe: ffdh.FFDHE4096(),
}

// FFDHE6144 returns a [Group] which implements ffdhe6144 (RFC 7919, Appendix.A.4).
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func FFDHE6144() Group { return ffdhe6144 }

var ffdhe6144 = &ffdheGroup{
	ffdhe: ffdh.FFDHE6144(),
}

// FFDHE8192 returns a [Group] which implements ffdhe8192 (RFC 7919, Appendix.A.5).
//
// Multiple invocations of this function will return the same value, which can
// be used for equality checks and switch statements.
func FFDHE8192() Group { return ffdhe8192 }

var ffdhe8192 = &ffdheGroup{
	ffdhe: ffdh.FFDHE8192(),
}
