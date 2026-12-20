package ed448

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"log"
	"os"
	"strings"
	"testing"
)

func Example_ed448ctx() {
	pub, priv, err := GenerateKey(nil)
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("The quick brown fox jumps over the lazy dog")

	sig, err := priv.Sign(nil, msg, &Options{
		Context: "Example_ed448ctx",
	})
	if err != nil {
		log.Fatal(err)
	}

	if err := VerifyWithOptions(pub, msg, sig, &Options{
		Context: "Example_ed448ctx",
	}); err != nil {
		log.Fatal("invalid signature")
	}
}

func TestGenerateKey(t *testing.T) {
	// nil is like using crypto/rand.Reader.
	public, private, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(public.Bytes()) != PublicKeySize {
		t.Errorf("public key has the wrong size: %d", len(public.Bytes()))
	}
	if len(private.Bytes()) != PrivateKeySize {
		t.Errorf("private key has the wrong size: %d", len(private.Bytes()))
	}
	if !public.Equal(private.Public()) {
		t.Errorf("public key doesn't match private key")
	}
	fromSeed := NewKeyFromSeed(private.Seed())
	if !private.Equal(fromSeed) {
		t.Errorf("recreating key pair from seed gave different private key")
	}

	_, k2, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if private.Equal(k2) {
		t.Errorf("GenerateKey returned the same private key twice")
	}

	_, k3, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if private.Equal(k3) {
		t.Errorf("GenerateKey returned the same private key twice")
	}

	// GenerateKey is documented to be the same as NewKeyFromSeed.
	seed := make([]byte, SeedSize)
	rand.Read(seed)
	_, k4, err := GenerateKey(bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	k4n := NewKeyFromSeed(seed)
	if !k4.Equal(k4n) {
		t.Errorf("GenerateKey with seed gave different private key")
	}
}

type zeroReader struct{}

func (zeroReader) Read(buf []byte) (int, error) {
	clear(buf)
	return len(buf), nil
}

func TestSignVerify(t *testing.T) {
	var zero zeroReader
	public, private, _ := GenerateKey(zero)

	message := []byte("test message")
	sig := Sign(private, message)
	if !Verify(public, message, sig) {
		t.Errorf("valid signature rejected")
	}

	wrongMessage := []byte("wrong message")
	if Verify(public, wrongMessage, sig) {
		t.Errorf("signature of different message accepted")
	}
}

// TestSignVerifyHashed checks the pre-hashed Ed448ph variant from RFC 8032,
// Section 7.5.
func TestSignVerifyHashed(t *testing.T) {
	// The Ed448ph "TEST abc" vector: PH(M) = SHAKE256("abc", 64).
	key, _ := hex.DecodeString("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49")
	expectedSig, _ := hex.DecodeString("822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00")
	message := []byte("abc")
	ph := sha3.SumSHAKE256(message, 64)

	private := NewKeyFromSeed(key)
	public := private.Public().(*PublicKey)

	sig, err := private.Sign(nil, ph, &Options{PreHash: true})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, expectedSig) {
		t.Error("signature doesn't match test vector")
	}
	if err := VerifyWithOptions(public, ph, sig, &Options{PreHash: true}); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}
	if err := VerifyWithOptions(public, ph, sig, &Options{}); err == nil {
		t.Errorf("Ed448ph signature accepted without PreHash")
	}
	if err := VerifyWithOptions(public, message, sig, &Options{PreHash: true}); err == nil {
		t.Errorf("unhashed message accepted for Ed448ph")
	}
	if _, err := private.Sign(nil, ph, crypto.SHA512); err == nil {
		t.Errorf("expected error for a crypto.Hash opts")
	}

	wrongHash := sha3.SumSHAKE256([]byte("wrong message"), 64)
	if VerifyWithOptions(public, wrongHash, sig, &Options{PreHash: true}) == nil {
		t.Errorf("signature of different message accepted")
	}

	sig[0] ^= 0xff
	if VerifyWithOptions(public, ph, sig, &Options{PreHash: true}) == nil {
		t.Errorf("invalid signature accepted")
	}
	sig[0] ^= 0xff
	sig[SignatureSize-1] ^= 0xff
	if VerifyWithOptions(public, ph, sig, &Options{PreHash: true}) == nil {
		t.Errorf("invalid signature accepted")
	}

	// Ed448ph with context.
	sig, err = private.Sign(nil, ph, &Options{PreHash: true, Context: "123"})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWithOptions(public, ph, sig, &Options{PreHash: true, Context: "123"}); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}
	if err := VerifyWithOptions(public, ph, sig, &Options{PreHash: true, Context: "321"}); err == nil {
		t.Errorf("expected error for wrong context")
	}
}

func TestSignVerifyContext(t *testing.T) {
	// From RFC 8032, Section 7.4, "1 octet (with context)".
	key, _ := hex.DecodeString("c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e")
	expectedSig, _ := hex.DecodeString("d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00")
	message, _ := hex.DecodeString("03")
	context := "foo"

	private := NewKeyFromSeed(key)
	public := private.Public().(*PublicKey)
	sig, err := private.Sign(nil, message, &Options{Context: context})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, expectedSig) {
		t.Error("signature doesn't match test vector")
	}
	if err := VerifyWithOptions(public, message, sig, &Options{Context: context}); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}

	if VerifyWithOptions(public, []byte("bar"), sig, &Options{Context: context}) == nil {
		t.Errorf("signature of different message accepted")
	}
	if VerifyWithOptions(public, message, sig, &Options{Context: "bar"}) == nil {
		t.Errorf("signature with different context accepted")
	}
	if VerifyWithOptions(public, message, sig, &Options{}) == nil {
		t.Errorf("signature with empty context accepted")
	}

	sig[0] ^= 0xff
	if VerifyWithOptions(public, message, sig, &Options{Context: context}) == nil {
		t.Errorf("invalid signature accepted")
	}
	sig[0] ^= 0xff
	sig[SignatureSize-1] ^= 0xff
	if VerifyWithOptions(public, message, sig, &Options{Context: context}) == nil {
		t.Errorf("invalid signature accepted")
	}

	if _, err := private.Sign(nil, message, &Options{Context: string(make([]byte, 256))}); err == nil {
		t.Errorf("Sign accepted an oversized context")
	}
	if err := VerifyWithOptions(public, message, sig, &Options{Context: string(make([]byte, 256))}); err == nil {
		t.Errorf("Verify accepted an oversized context")
	}
}

func TestCryptoSigner(t *testing.T) {
	var zero zeroReader
	public, private, _ := GenerateKey(zero)

	signer := crypto.Signer(private)

	publicInterface := signer.Public()
	public2, ok := publicInterface.(*PublicKey)
	if !ok {
		t.Fatalf("expected PublicKey from Public() but got %T", publicInterface)
	}

	if !public.Equal(public2) {
		t.Errorf("public keys do not match: original:%x vs Public():%x", public.Bytes(), public2.Bytes())
	}

	message := []byte("message")
	signature, err := signer.Sign(zero, message, &Options{})
	if err != nil {
		t.Fatalf("error from Sign(): %s", err)
	}

	signature2, err := signer.Sign(zero, message, &Options{})
	if err != nil {
		t.Fatalf("error from Sign(): %s", err)
	}
	if !bytes.Equal(signature, signature2) {
		t.Errorf("signatures keys do not match")
	}

	if !Verify(public, message, signature) {
		t.Errorf("Verify failed on signature from Sign()")
	}
}

func TestEqual(t *testing.T) {
	public, private, _ := GenerateKey(rand.Reader)

	if !public.Equal(public) {
		t.Errorf("public key is not equal to itself: %x", public.Bytes())
	}
	if !public.Equal(crypto.Signer(private).Public()) {
		t.Errorf("private.Public() is not Equal to public: %x", public.Bytes())
	}
	if !private.Equal(private) {
		t.Errorf("private key is not equal to itself: %x", private.Bytes())
	}

	otherPub, otherPriv, _ := GenerateKey(rand.Reader)
	if public.Equal(otherPub) {
		t.Errorf("different public keys are Equal")
	}
	if private.Equal(otherPriv) {
		t.Errorf("different private keys are Equal")
	}
}

func TestGolden(t *testing.T) {
	// testdata/sign.input.gz holds 128 Ed448 vectors in the same format as the
	// ed25519 sign.input file: priv||pub : pub : msg : sig||msg : empty.
	//
	// The first 8 vectors are the pure Ed448 cases from RFC 8032, Section 7.4;
	// the remaining 120 were generated with OpenSSL 3.5 for message lengths
	// 1..120 bytes. Only the pure, context-less variant is represented.
	testDataZ, err := os.Open("testdata/sign.input.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer testDataZ.Close()
	testData, err := gzip.NewReader(testDataZ)
	if err != nil {
		t.Fatal(err)
	}
	defer testData.Close()

	scanner := bufio.NewScanner(testData)
	lineNo := 0

	for scanner.Scan() {
		lineNo++

		line := scanner.Text()
		parts := strings.Split(line, ":")
		if len(parts) != 5 {
			t.Fatalf("bad number of parts on line %d", lineNo)
		}

		privBytes, _ := hex.DecodeString(parts[0])
		pubKey, _ := hex.DecodeString(parts[1])
		msg, _ := hex.DecodeString(parts[2])
		sig, _ := hex.DecodeString(parts[3])
		// The signatures in the test vectors also include the message
		// at the end, but we just want R and S.
		sig = sig[:SignatureSize]

		if l := len(pubKey); l != PublicKeySize {
			t.Fatalf("bad public key length on line %d: got %d bytes", lineNo, l)
		}

		priv2 := NewKeyFromSeed(privBytes[:SeedSize])
		if !bytes.Equal(privBytes, priv2.Bytes()) {
			t.Errorf("recreating key pair gave different private key on line %d", lineNo)
		}

		pubKey2 := priv2.Public().(*PublicKey)
		if !bytes.Equal(pubKey, pubKey2.Bytes()) {
			t.Errorf("recreating key pair gave different public key on line %d: %x vs %x", lineNo, pubKey, pubKey2.Bytes())
		}

		if seed := priv2.Seed(); !bytes.Equal(privBytes[:SeedSize], seed) {
			t.Errorf("recreating key pair gave different seed on line %d", lineNo)
		}

		sig2 := Sign(priv2, msg)
		if !bytes.Equal(sig, sig2) {
			t.Errorf("different signature result on line %d: %x vs %x", lineNo, sig, sig2)
		}

		if !Verify(pubKey2, msg, sig2) {
			t.Errorf("signature failed to verify on line %d", lineNo)
		}
	}

	if err := scanner.Err(); err != nil {
		t.Fatalf("error reading test data: %s", err)
	}
}

func TestMalleability(t *testing.T) {
	// RFC 8032, Section 5.2.7 requires S to be in [0, L). Adding a multiple of
	// L to S must not produce a second valid signature.
	//
	// The malleability vectors for this are in the Wycheproof file
	// (flags SignatureMalleability), but check the property directly too.
	priv := NewKeyFromSeed(make([]byte, SeedSize))
	pub := priv.Public().(*PublicKey)
	msg := []byte("Test")
	sig := Sign(priv, msg)

	bad := bytes.Clone(sig)
	for i := SeedSize; i < len(bad); i++ {
		bad[i] = 0xff
	}
	if Verify(pub, msg, bad) {
		t.Fatal("accepted signature with non-canonical S")
	}

	// A signature with an S value exactly equal to the group order L.
	// L little-endian: f3 44 ... ff 3f, with the final octet zero.
	bad = bytes.Clone(sig)
	copy(bad[SeedSize:], append([]byte{
		0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23,
		0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
		0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4,
		0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0x00,
	}, make([]byte, SignatureSize-SeedSize-57)...))
	if Verify(pub, msg, bad) {
		t.Fatal("accepted signature with S == L")
	}
}

func BenchmarkKeyGeneration(b *testing.B) {
	var zero zeroReader
	for b.Loop() {
		if _, _, err := GenerateKey(zero); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewKeyFromSeed(b *testing.B) {
	seed := make([]byte, SeedSize)
	for b.Loop() {
		_ = NewKeyFromSeed(seed)
	}
}

func BenchmarkSigning(b *testing.B) {
	var zero zeroReader
	_, priv, err := GenerateKey(zero)
	if err != nil {
		b.Fatal(err)
	}
	message := []byte("Hello, world!")
	b.ResetTimer()
	for b.Loop() {
		Sign(priv, message)
	}
}

func BenchmarkVerification(b *testing.B) {
	var zero zeroReader
	pub, priv, err := GenerateKey(zero)
	if err != nil {
		b.Fatal(err)
	}
	message := []byte("Hello, world!")
	signature := Sign(priv, message)
	b.ResetTimer()
	for b.Loop() {
		Verify(pub, message, signature)
	}
}
