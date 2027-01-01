// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func algPtr(a Algorithm) *Algorithm { return &a }

func TestSign1RFC9052C21(t *testing.T) {
	// RFC 9052 Appendix C.2.1: COSE_Sign1 ES256 deterministic RFC 6979.
	d := mustHex(t, "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3")
	key, err := NewEC2PrivateKey(CurveP256, d, KeyParts{
		KeyIdentifier: []byte("11"),
		Algorithm:     algPtr(AlgES256),
	})
	if err != nil {
		t.Fatalf("NewEC2PrivateKey: %v", err)
	}
	payload := []byte("This is the content.")
	msg, err := SignPayload(payload, key, SignOptions{SkipCanonicalize: true})
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	wire, err := msg.ToBytes()
	if err != nil {
		t.Fatalf("ToBytes: %v", err)
	}
	parsed, err := ParseSign1Bytes(wire)
	if err != nil {
		t.Fatalf("ParseSign1Bytes: %v", err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if v := parsed.Verify(pub); !v.Verified {
		t.Fatalf("Verify failed: %s", v.Reason)
	}

	// RFC 9052 C.2.1 exact wire verification (expected signature from RFC 9052 / RFC 6979).
	expectedSig := mustHex(t, "8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36")
	if !bytes.Equal(msg.Signature, expectedSig) {
		t.Fatalf("RFC 9052 C.2.1 signature mismatch:\ngot:  %x\nwant: %x", msg.Signature, expectedSig)
	}
}

func TestAllEC2CurvesSignVerifyAndECDH(t *testing.T) {
	curves := []struct {
		curve Curve
		alg   Algorithm
	}{
		{CurveP256, AlgESP256},
		{CurveP384, AlgESP384},
		{CurveP521, AlgESP512},
		{CurveSecp256k1, AlgES256K},
		{CurveBrainpoolP256r1, AlgESB256},
		{CurveBrainpoolP320r1, AlgESB320},
		{CurveBrainpoolP384r1, AlgESB384},
		{CurveBrainpoolP512r1, AlgESB512},
	}

	payload := []byte("metrological reading 123.45 Wh")
	for _, tc := range curves {
		t.Run(tc.curve.Name(), func(t *testing.T) {
			dA := make([]byte, tc.curve.OrderSize())
			dA[len(dA)-1] = 7
			dB := make([]byte, tc.curve.OrderSize())
			dB[len(dB)-1] = 11

			keyA, err := NewEC2PrivateKey(tc.curve, dA, KeyParts{Algorithm: algPtr(tc.alg)})
			if err != nil {
				t.Fatalf("keyA: %v", err)
			}
			keyB, err := NewEC2PrivateKey(tc.curve, dB, KeyParts{Algorithm: algPtr(tc.alg)})
			if err != nil {
				t.Fatalf("keyB: %v", err)
			}

			msg, err := SignPayload(payload, keyA, SignOptions{SkipCanonicalize: true})
			if err != nil {
				t.Fatalf("SignPayload: %v", err)
			}
			pubA, _ := keyA.PublicKey()
			if v := msg.Verify(pubA); !v.Verified {
				t.Fatalf("Verify failed: %s", v.Reason)
			}

			// Point compression round-trip.
			yOdd := keyA.Y[len(keyA.Y)-1]&1 == 1
			compPub, err := NewEC2CompressedPublicKey(tc.curve, keyA.X, yOdd, KeyParts{Algorithm: algPtr(tc.alg)})
			if err != nil {
				t.Fatalf("NewEC2CompressedPublicKey: %v", err)
			}
			if !bytes.Equal(compPub.Y, keyA.Y) {
				t.Fatalf("decompressed Y mismatch")
			}
			if v := msg.Verify(compPub); !v.Verified {
				t.Fatalf("Verify with decompressed key failed: %s", v.Reason)
			}

			// ECDH symmetry check.
			pubABytes, _ := keyA.publicKeyBytes()
			pubBBytes, _ := keyB.publicKeyBytes()
			s1, err := ecdhSharedSecret(tc.curve, keyA.D, pubBBytes)
			if err != nil {
				t.Fatalf("ecdh s1: %v", err)
			}
			s2, err := ecdhSharedSecret(tc.curve, keyB.D, pubABytes)
			if err != nil {
				t.Fatalf("ecdh s2: %v", err)
			}
			if !bytes.Equal(s1, s2) {
				t.Fatalf("ECDH secrets differ on %s", tc.curve.Name())
			}
		})
	}
}

func TestEdDSAAndPostQuantumAndComposite(t *testing.T) {
	payload := []byte("PQC + classical hybrid metrological payload")

	// Ed25519 & Ed448
	for _, tc := range []struct {
		curve Curve
		alg   Algorithm
	}{
		{CurveEd25519, AlgEd25519},
		{CurveEd448, AlgEd448},
	} {
		seed := make([]byte, tc.curve.OrderSize())
		for i := range seed {
			seed[i] = byte(i + 1)
		}
		k, err := NewOKPPrivateKey(tc.curve, seed, KeyParts{Algorithm: algPtr(tc.alg)})
		if err != nil {
			t.Fatalf("%s key: %v", tc.curve.Name(), err)
		}
		msg, err := SignPayload(payload, k, SignOptions{SkipCanonicalize: true})
		if err != nil {
			t.Fatalf("%s sign: %v", tc.curve.Name(), err)
		}
		pub, _ := k.PublicKey()
		if v := msg.Verify(pub); !v.Verified {
			t.Fatalf("%s verify failed: %s", tc.curve.Name(), v.Reason)
		}
		// Ed448 unused bits refusal check (RFC 8032 §5.2.3).
		if tc.curve == CurveEd448 {
			badSig := bytes.Clone(msg.Signature)
			badSig[56] |= 0x01
			badMsg, _ := NewSign1(msg.ProtectedHeaderBytes, &msg.UnprotectedHeader, msg.Payload, badSig, true)
			if v := badMsg.Verify(pub); v.Verified {
				t.Fatalf("Ed448 accepted non-zero unused bits in R!")
			}
		}
	}

	// ML-DSA-44 / 65 / 87 + Composite ML-DSA-44-Ed25519
	for _, alg := range []Algorithm{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgMLDSA44Ed25519} {
		_, privSize, _ := alg.AKPSizes()
		seed := make([]byte, privSize)
		for i := range seed {
			seed[i] = byte(0xA0 + i)
		}
		k, err := NewAKPPrivateKey(alg, seed, KeyParts{})
		if err != nil {
			t.Fatalf("%s key: %v", alg.Name(), err)
		}
		msg, err := SignPayload(payload, k, SignOptions{SkipCanonicalize: true})
		if err != nil {
			t.Fatalf("%s sign: %v", alg.Name(), err)
		}
		// Deterministic check: signing again yields identical bytes.
		msg2, err := SignPayload(payload, k, SignOptions{SkipCanonicalize: true})
		if err != nil {
			t.Fatalf("%s sign2: %v", alg.Name(), err)
		}
		if !bytes.Equal(msg.Signature, msg2.Signature) {
			t.Fatalf("%s signing was not deterministic!", alg.Name())
		}
		pub, _ := k.PublicKey()
		if v := msg.Verify(pub); !v.Verified {
			t.Fatalf("%s verify failed: %s", alg.Name(), v.Reason)
		}
		// Flip 1 bit in signature -> must fail.
		tampered := bytes.Clone(msg.Signature)
		tampered[len(tampered)-1] ^= 0x01
		bad, _ := NewSign1(msg.ProtectedHeaderBytes, &msg.UnprotectedHeader, msg.Payload, tampered, true)
		if v := bad.Verify(pub); v.Verified {
			t.Fatalf("%s verified a tampered signature!", alg.Name())
		}
		// RFC 9679 / RFC 9964 thumbprint works on AKP keys.
		if tp, err := pub.Thumbprint(DigestSHA256); err != nil || len(tp) != 32 {
			t.Fatalf("%s thumbprint failed: %v", alg.Name(), err)
		}
	}
}

func TestRSAPSSAndPKCS1(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	priv.Precompute()
	eBytes := []byte{0x01, 0x00, 0x01} // 65537

	for _, alg := range []Algorithm{AlgPS256, AlgPS384, AlgPS512, AlgRS256, AlgRS384, AlgRS512} {
		coseKey, err := NewRSAPrivateKey(
			priv.N.Bytes(),
			eBytes,
			priv.D.Bytes(),
			priv.Primes[0].Bytes(),
			priv.Primes[1].Bytes(),
			priv.Precomputed.Dp.Bytes(),
			priv.Precomputed.Dq.Bytes(),
			priv.Precomputed.Qinv.Bytes(),
			nil,
			KeyParts{Algorithm: algPtr(alg)},
		)
		if err != nil {
			t.Fatalf("NewRSAPrivateKey(%s): %v", alg.Name(), err)
		}
		msg, err := SignPayload([]byte("RSA test message"), coseKey, SignOptions{SkipCanonicalize: true})
		if err != nil {
			t.Fatalf("SignPayload(%s): %v", alg.Name(), err)
		}
		pub, _ := coseKey.PublicKey()
		if v := msg.Verify(pub); !v.Verified {
			t.Fatalf("Verify(%s) failed: %s", alg.Name(), v.Reason)
		}
	}

	// Modulus < 2048 bits must be rejected (RFC 8230 §6.1).
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa 1024: %v", err)
	}
	if _, err := NewRSAPublicKey(small.N.Bytes(), eBytes, KeyParts{}); err == nil {
		t.Fatalf("expected < 2048-bit RSA modulus to be rejected!")
	}
}

func TestCountersignaturesAndMultiSign(t *testing.T) {
	k1, _ := NewEC2PrivateKey(CurveP256, mustHex(t, "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3"), KeyParts{Algorithm: algPtr(AlgES256), KeyIdentifier: []byte("k1")})
	k2, _ := NewOKPPrivateKey(CurveEd25519, mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), KeyParts{Algorithm: algPtr(AlgEd25519), KeyIdentifier: []byte("k2")})

	// COSE_Sign1 + two RFC 9338 v2 countersignatures
	s1, err := SignPayload([]byte("hello countersign"), k1, SignOptions{SkipCanonicalize: true})
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	s1, err = s1.AddCountersignature(k2, nil)
	if err != nil {
		t.Fatalf("AddCountersignature 1: %v", err)
	}
	s1, err = s1.AddCountersignature(k1, nil)
	if err != nil {
		t.Fatalf("AddCountersignature 2: %v", err)
	}
	wire, err := s1.ToBytes()
	if err != nil {
		t.Fatalf("ToBytes: %v", err)
	}
	rt, err := ParseSign1Bytes(wire)
	if err != nil {
		t.Fatalf("ParseSign1Bytes: %v", err)
	}
	cs, err := rt.Countersignatures()
	if err != nil || len(cs) != 2 {
		t.Fatalf("Countersignatures: len=%d err=%v", len(cs), err)
	}
	p1, _ := k1.PublicKey()
	p2, _ := k2.PublicKey()
	if v := rt.VerifyCountersignature(cs[0], p2); !v.Verified {
		t.Fatalf("cs[0] verify failed: %s", v.Reason)
	}
	if v := rt.VerifyCountersignature(cs[1], p1); !v.Verified {
		t.Fatalf("cs[1] verify failed: %s", v.Reason)
	}

	// COSE_Sign multi-signer + threshold + VerifyAll
	ms, err := SignMulti([]byte("multi-signer payload"), k1, SignOptions{SkipCanonicalize: true})
	if err != nil {
		t.Fatalf("SignMulti: %v", err)
	}
	ms, err = ms.AddSignature(k2, nil)
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	if v := ms.VerifyAll([]*Key{p1, p2}); !v.Verified {
		t.Fatalf("VerifyAll failed: %s", v.Reason)
	}
	// Duplicate key aliases must NOT satisfy threshold=2!
	if v := ms.VerifyThreshold([]*Key{p1, p1}, 2); v.Verified {
		t.Fatalf("VerifyThreshold accepted duplicate keys!")
	}
}

func TestSecretRedaction(t *testing.T) {
	secretHex := "deadbeefcafebabe0102030405060708090a0b0c0d0e0f101112131415161718"
	secret := mustHex(t, secretHex)
	keys := []*Key{}

	if k, err := NewEC2PrivateKey(CurveP256, secret, KeyParts{}); err == nil {
		keys = append(keys, k)
	}
	if k, err := NewOKPPrivateKey(CurveEd25519, secret, KeyParts{}); err == nil {
		keys = append(keys, k)
	}
	if k, err := NewSymmetricKey(secret, KeyParts{}); err == nil {
		keys = append(keys, k)
	}
	if k, err := NewAKPPrivateKey(AlgMLDSA44, secret, KeyParts{}); err == nil {
		keys = append(keys, k)
	}

	for _, k := range keys {
		for _, rendered := range []string{fmt.Sprint(k), fmt.Sprintf("%#v", k)} {
			if strings.Contains(strings.ToLower(rendered), "deadbeef") {
				t.Fatalf("key formatting leaked secret bytes: %s", rendered)
			}
			if !strings.Contains(rendered, "<redacted>") {
				t.Fatalf("key formatting missing <redacted>: %s", rendered)
			}
		}
	}
}

func TestRFC9679ThumbprintExample(t *testing.T) {
	// RFC 9679 §5.4 P-256 example.
	x := mustHex(t, "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d")
	y := mustHex(t, "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")
	k, err := NewEC2PublicKey(CurveP256, x, y, KeyParts{KeyIdentifier: []byte("ignored")})
	if err != nil {
		t.Fatalf("NewEC2PublicKey: %v", err)
	}
	tp, err := k.Thumbprint(DigestSHA256)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	want := mustHex(t, "496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec")
	if !bytes.Equal(tp, want) {
		t.Fatalf("RFC 9679 thumbprint mismatch:\ngot:  %x\nwant: %x", tp, want)
	}
}

func TestCritAndIVConflicts(t *testing.T) {
	// crit in unprotected header must fail.
	unprot, _ := NewHeaders([]HeaderParam{{Label: IntLabel(HeaderCritical), Value: mcbor.ArrayValue([]mcbor.Value{IntLabel(1)})}})
	if v := VerifyCriticalHeaderParameters(EmptyHeaders(), unprot, nil); v.Verified {
		t.Fatalf("expected unprotected crit to fail")
	}
	// IV + Partial IV in same layer must fail.
	p, _ := NewHeaders([]HeaderParam{{Label: IntLabel(HeaderIV), Value: mcbor.BytesValue(make([]byte, 12))}})
	u, _ := NewHeaders([]HeaderParam{{Label: IntLabel(HeaderPartialIV), Value: mcbor.BytesValue([]byte{1, 2})}})
	if v := VerifyInitializationVectors(p, u); v.Verified {
		t.Fatalf("expected IV + Partial IV conflict to fail")
	}
}
