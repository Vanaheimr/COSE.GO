// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// DigestAlgorithm identifies a SHA-2 digest used by COSE algorithms.
type DigestAlgorithm uint8

const (
	DigestSHA256 DigestAlgorithm = iota + 1
	DigestSHA384
	DigestSHA512
)

// Name returns the standard digest name.
func (d DigestAlgorithm) Name() string {
	switch d {
	case DigestSHA256:
		return "SHA-256"
	case DigestSHA384:
		return "SHA-384"
	case DigestSHA512:
		return "SHA-512"
	default:
		return ""
	}
}

// OutputLen returns the digest output size in bytes.
func (d DigestAlgorithm) OutputLen() int {
	switch d {
	case DigestSHA256:
		return 32
	case DigestSHA384:
		return 48
	case DigestSHA512:
		return 64
	default:
		return 0
	}
}

func (d DigestAlgorithm) newHash() hash.Hash {
	switch d {
	case DigestSHA256:
		return sha256.New()
	case DigestSHA384:
		return sha512.New384()
	case DigestSHA512:
		return sha512.New()
	default:
		panic("unsupported digest algorithm")
	}
}

// Digest computes the SHA-2 hash of data.
func Digest(alg DigestAlgorithm, data []byte) []byte {
	h := alg.newHash()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// TagsEqual compares two authentication tags or digests in constant time.
func TagsEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// AlgorithmFamily classifies a COSE algorithm.
type AlgorithmFamily uint8

const (
	FamilyECDSA AlgorithmFamily = iota + 1
	FamilyEdDSA
	FamilyMLDSA
	FamilyComposite
	FamilyRSAPSS
	FamilyRSAPKCS1
	FamilyHMAC
	FamilyAESGCM
	FamilyChaCha20Poly1305
	FamilyDirect
	FamilyKeyWrap
	FamilyECDHDirect
	FamilyECDHKeyWrap
	FamilyHash
)

// Algorithm identifies a registered COSE algorithm (IANA "COSE Algorithms").
type Algorithm int64

const (
	// ECDSA — curve-agnostic (RFC 9053 §2.1, RFC 8812)
	AlgES256  Algorithm = -7
	AlgES384  Algorithm = -35
	AlgES512  Algorithm = -36
	AlgES256K Algorithm = -47
	// ECDSA — fully specified (RFC 9864)
	AlgESP256 Algorithm = -9
	AlgESP384 Algorithm = -51
	AlgESP512 Algorithm = -52
	AlgESB256 Algorithm = -265
	AlgESB320 Algorithm = -266
	AlgESB384 Algorithm = -267
	AlgESB512 Algorithm = -268
	// EdDSA (RFC 9053 §2.2, RFC 9864)
	AlgEdDSA   Algorithm = -8
	AlgEd25519 Algorithm = -19
	AlgEd448   Algorithm = -53
	// Post-Quantum ML-DSA (RFC 9964)
	AlgMLDSA44 Algorithm = -48
	AlgMLDSA65 Algorithm = -49
	AlgMLDSA87 Algorithm = -50
	// Hybrid Post-Quantum Composite (RFC 10073)
	AlgMLDSA44Ed25519 Algorithm = -58
	// RSA (RFC 8230, RFC 8812)
	AlgPS256 Algorithm = -37
	AlgPS384 Algorithm = -38
	AlgPS512 Algorithm = -39
	AlgRS256 Algorithm = -257
	AlgRS384 Algorithm = -258
	AlgRS512 Algorithm = -259
	// HMAC (RFC 9053 §3.1)
	AlgHMAC256_64  Algorithm = 4
	AlgHMAC256_256 Algorithm = 5
	AlgHMAC384_384 Algorithm = 6
	AlgHMAC512_512 Algorithm = 7
	// Content encryption AEAD (RFC 9053 §4.1, §4.3)
	AlgA128GCM          Algorithm = 1
	AlgA192GCM          Algorithm = 2
	AlgA256GCM          Algorithm = 3
	AlgChaCha20Poly1305 Algorithm = 24
	// Direct & AES Key Wrap (RFC 9053 §6.1, §6.2)
	AlgDirect Algorithm = -6
	AlgA128KW Algorithm = -3
	AlgA192KW Algorithm = -4
	AlgA256KW Algorithm = -5
	// ECDH-ES (RFC 9053 §6.3)
	AlgECDHESHKDF256 Algorithm = -25
	AlgECDHESHKDF512 Algorithm = -26
	AlgECDHESA128KW  Algorithm = -29
	AlgECDHESA192KW  Algorithm = -30
	AlgECDHESA256KW  Algorithm = -31
	// Hash algorithms (RFC 9054)
	AlgSHA256 Algorithm = -16
	AlgSHA384 Algorithm = -43
	AlgSHA512 Algorithm = -44
	AlgSHA1   Algorithm = -14
)

// AllAlgorithms lists every registered COSE algorithm supported by this package.
var AllAlgorithms = []Algorithm{
	AlgES256, AlgES384, AlgES512, AlgES256K,
	AlgESP256, AlgESP384, AlgESP512,
	AlgESB256, AlgESB320, AlgESB384, AlgESB512,
	AlgEdDSA, AlgEd25519, AlgEd448,
	AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
	AlgMLDSA44Ed25519,
	AlgPS256, AlgPS384, AlgPS512,
	AlgRS256, AlgRS384, AlgRS512,
	AlgHMAC256_64, AlgHMAC256_256, AlgHMAC384_384, AlgHMAC512_512,
	AlgA128GCM, AlgA192GCM, AlgA256GCM, AlgChaCha20Poly1305,
	AlgDirect, AlgA128KW, AlgA192KW, AlgA256KW,
	AlgECDHESHKDF256, AlgECDHESHKDF512,
	AlgECDHESA128KW, AlgECDHESA192KW, AlgECDHESA256KW,
	AlgSHA256, AlgSHA384, AlgSHA512, AlgSHA1,
}

// ID returns the IANA COSE algorithm integer identifier.
func (a Algorithm) ID() int64 { return int64(a) }

// Name returns the registered COSE algorithm name.
func (a Algorithm) Name() string {
	switch a {
	case AlgES256:
		return "ES256"
	case AlgES384:
		return "ES384"
	case AlgES512:
		return "ES512"
	case AlgES256K:
		return "ES256K"
	case AlgESP256:
		return "ESP256"
	case AlgESP384:
		return "ESP384"
	case AlgESP512:
		return "ESP512"
	case AlgESB256:
		return "ESB256"
	case AlgESB320:
		return "ESB320"
	case AlgESB384:
		return "ESB384"
	case AlgESB512:
		return "ESB512"
	case AlgEdDSA:
		return "EdDSA"
	case AlgEd25519:
		return "Ed25519"
	case AlgEd448:
		return "Ed448"
	case AlgMLDSA44:
		return "ML-DSA-44"
	case AlgMLDSA65:
		return "ML-DSA-65"
	case AlgMLDSA87:
		return "ML-DSA-87"
	case AlgMLDSA44Ed25519:
		return "ML-DSA-44-Ed25519"
	case AlgPS256:
		return "PS256"
	case AlgPS384:
		return "PS384"
	case AlgPS512:
		return "PS512"
	case AlgRS256:
		return "RS256"
	case AlgRS384:
		return "RS384"
	case AlgRS512:
		return "RS512"
	case AlgHMAC256_64:
		return "HMAC 256/64"
	case AlgHMAC256_256:
		return "HMAC 256/256"
	case AlgHMAC384_384:
		return "HMAC 384/384"
	case AlgHMAC512_512:
		return "HMAC 512/512"
	case AlgA128GCM:
		return "A128GCM"
	case AlgA192GCM:
		return "A192GCM"
	case AlgA256GCM:
		return "A256GCM"
	case AlgChaCha20Poly1305:
		return "ChaCha20/Poly1305"
	case AlgDirect:
		return "direct"
	case AlgA128KW:
		return "A128KW"
	case AlgA192KW:
		return "A192KW"
	case AlgA256KW:
		return "A256KW"
	case AlgECDHESHKDF256:
		return "ECDH-ES + HKDF-256"
	case AlgECDHESHKDF512:
		return "ECDH-ES + HKDF-512"
	case AlgECDHESA128KW:
		return "ECDH-ES + A128KW"
	case AlgECDHESA192KW:
		return "ECDH-ES + A192KW"
	case AlgECDHESA256KW:
		return "ECDH-ES + A256KW"
	case AlgSHA256:
		return "SHA-256"
	case AlgSHA384:
		return "SHA-384"
	case AlgSHA512:
		return "SHA-512"
	case AlgSHA1:
		return "SHA-1"
	default:
		return ""
	}
}

func (a Algorithm) String() string { return a.Name() }

// Family returns the cryptographic family of the algorithm.
func (a Algorithm) Family() AlgorithmFamily {
	switch a {
	case AlgES256, AlgES384, AlgES512, AlgES256K,
		AlgESP256, AlgESP384, AlgESP512,
		AlgESB256, AlgESB320, AlgESB384, AlgESB512:
		return FamilyECDSA
	case AlgEdDSA, AlgEd25519, AlgEd448:
		return FamilyEdDSA
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		return FamilyMLDSA
	case AlgMLDSA44Ed25519:
		return FamilyComposite
	case AlgPS256, AlgPS384, AlgPS512:
		return FamilyRSAPSS
	case AlgRS256, AlgRS384, AlgRS512:
		return FamilyRSAPKCS1
	case AlgHMAC256_64, AlgHMAC256_256, AlgHMAC384_384, AlgHMAC512_512:
		return FamilyHMAC
	case AlgA128GCM, AlgA192GCM, AlgA256GCM:
		return FamilyAESGCM
	case AlgChaCha20Poly1305:
		return FamilyChaCha20Poly1305
	case AlgDirect:
		return FamilyDirect
	case AlgA128KW, AlgA192KW, AlgA256KW:
		return FamilyKeyWrap
	case AlgECDHESHKDF256, AlgECDHESHKDF512:
		return FamilyECDHDirect
	case AlgECDHESA128KW, AlgECDHESA192KW, AlgECDHESA256KW:
		return FamilyECDHKeyWrap
	case AlgSHA256, AlgSHA384, AlgSHA512, AlgSHA1:
		return FamilyHash
	default:
		return 0
	}
}

// IsSigning reports whether the algorithm is a digital signature algorithm.
func (a Algorithm) IsSigning() bool {
	switch a.Family() {
	case FamilyECDSA, FamilyEdDSA, FamilyMLDSA, FamilyComposite, FamilyRSAPSS, FamilyRSAPKCS1:
		return true
	default:
		return false
	}
}

// IsContentEncryption reports whether the algorithm is a content AEAD algorithm.
func (a Algorithm) IsContentEncryption() bool {
	return a.Family() == FamilyAESGCM || a.Family() == FamilyChaCha20Poly1305
}

// Hash returns the associated SHA-2 digest, if any.
// SHA-1 intentionally returns (0, false) because RFC 9054 marks SHA-1 "Filter Only".
func (a Algorithm) Hash() (DigestAlgorithm, bool) {
	switch a {
	case AlgES256, AlgES256K, AlgESP256, AlgESB256,
		AlgPS256, AlgRS256,
		AlgHMAC256_64, AlgHMAC256_256,
		AlgECDHESHKDF256, AlgECDHESA128KW, AlgECDHESA192KW, AlgECDHESA256KW,
		AlgSHA256:
		return DigestSHA256, true
	case AlgES384, AlgESP384, AlgESB320, AlgESB384,
		AlgPS384, AlgRS384,
		AlgHMAC384_384,
		AlgSHA384:
		return DigestSHA384, true
	case AlgES512, AlgESP512, AlgESB512,
		AlgPS512, AlgRS512,
		AlgHMAC512_512,
		AlgECDHESHKDF512,
		AlgSHA512:
		return DigestSHA512, true
	default:
		return 0, false
	}
}

// FixedCurve returns the curve fixed by a fully-specified algorithm (RFC 9864 / RFC 8812).
func (a Algorithm) FixedCurve() (Curve, bool) {
	switch a {
	case AlgES256K:
		return CurveSecp256k1, true
	case AlgESP256:
		return CurveP256, true
	case AlgESP384:
		return CurveP384, true
	case AlgESP512:
		return CurveP521, true
	case AlgESB256:
		return CurveBrainpoolP256r1, true
	case AlgESB320:
		return CurveBrainpoolP320r1, true
	case AlgESB384:
		return CurveBrainpoolP384r1, true
	case AlgESB512:
		return CurveBrainpoolP512r1, true
	case AlgEd25519:
		return CurveEd25519, true
	case AlgEd448:
		return CurveEd448, true
	default:
		return 0, false
	}
}

// TagSize returns the HMAC tag width in bytes.
func (a Algorithm) TagSize() (int, bool) {
	switch a {
	case AlgHMAC256_64:
		return 8, true
	case AlgHMAC256_256:
		return 32, true
	case AlgHMAC384_384:
		return 48, true
	case AlgHMAC512_512:
		return 64, true
	default:
		return 0, false
	}
}

// KeySize returns the symmetric key or KEK size in bytes.
func (a Algorithm) KeySize() (int, bool) {
	switch a {
	case AlgA128GCM, AlgA128KW, AlgECDHESA128KW:
		return 16, true
	case AlgA192GCM, AlgA192KW, AlgECDHESA192KW:
		return 24, true
	case AlgA256GCM, AlgChaCha20Poly1305, AlgA256KW, AlgECDHESA256KW:
		return 32, true
	default:
		return 0, false
	}
}

// AKPSizes returns (publicKeySize, privateKeySize) for AKP algorithms (ML-DSA & Composite).
func (a Algorithm) AKPSizes() (int, int, bool) {
	switch a {
	case AlgMLDSA44:
		return mldsa44PublicKeySize, mldsaSeedSize, true
	case AlgMLDSA65:
		return mldsa65PublicKeySize, mldsaSeedSize, true
	case AlgMLDSA87:
		return mldsa87PublicKeySize, mldsaSeedSize, true
	case AlgMLDSA44Ed25519:
		return compositeMLDSA44Ed25519PubSize, compositeMLDSA44Ed25519PrivSize, true
	default:
		return 0, 0, false
	}
}

// ToCBOR encodes the algorithm identifier as a CBOR integer.
func (a Algorithm) ToCBOR() mcbor.Value {
	return mcbor.Int64Value(a.ID())
}

// AlgorithmFromID looks up an algorithm by IANA integer ID.
func AlgorithmFromID(id int64) (Algorithm, bool) {
	for _, a := range AllAlgorithms {
		if a.ID() == id {
			return a, true
		}
	}
	return 0, false
}

// AlgorithmFromName looks up an algorithm by registered name.
func AlgorithmFromName(name string) (Algorithm, bool) {
	for _, a := range AllAlgorithms {
		if a.Name() == name {
			return a, true
		}
	}
	return 0, false
}

// AlgorithmFromCBOR parses an algorithm from a CBOR integer value.
func AlgorithmFromCBOR(v mcbor.Value) (Algorithm, error) {
	if v.Kind != mcbor.KindInt || v.IntVal == nil {
		return 0, newError("The COSE algorithm identifier must be an integer!")
	}
	if !v.IntVal.IsInt64() {
		return 0, newErrorf("The COSE algorithm identifier %s is out of range!", v.IntVal.String())
	}
	id := v.IntVal.Int64()
	alg, ok := AlgorithmFromID(id)
	if !ok {
		return 0, newErrorf("The COSE algorithm %d is not registered!", id)
	}
	return alg, nil
}

func resolveCurve(alg Algorithm, keyCurve *Curve) (Curve, error) {
	if fixed, ok := alg.FixedCurve(); ok {
		if keyCurve != nil && *keyCurve != fixed {
			return 0, newErrorf("The COSE algorithm '%s' requires curve '%s', but the key is on '%s'!",
				alg.Name(), fixed.Name(), keyCurve.Name())
		}
		return fixed, nil
	}
	if keyCurve == nil {
		return 0, newErrorf("The COSE algorithm '%s' requires an elliptic curve on the key!", alg.Name())
	}
	return *keyCurve, nil
}

// SignRaw signs a raw message directly with alg and key (without COSE Sig_structure framing).
func SignRaw(alg Algorithm, key *Key, message, salt []byte) ([]byte, error) {
	if key == nil {
		return nil, newError("Signing key must not be nil!")
	}
	return signWithKey(alg, key, message, salt)
}

// VerifyRaw verifies a raw signature directly with alg and key (without COSE Sig_structure framing).
func VerifyRaw(alg Algorithm, key *Key, message, signature []byte) (bool, error) {
	if key == nil {
		return false, newError("Verification key must not be nil!")
	}
	return verifyWithKey(alg, key, message, signature)
}

func signWithKey(alg Algorithm, key *Key, toBeSigned []byte, salt []byte) ([]byte, error) {
	if err := key.validateFor(alg, true); err != nil {
		return nil, err
	}
	switch alg.Family() {
	case FamilyECDSA:
		curve, err := resolveCurve(alg, key.Curve)
		if err != nil {
			return nil, err
		}
		h, _ := alg.Hash()
		msgHash := Digest(h, toBeSigned)
		return ecdsaSign(curve, msgHash, key.D)
	case FamilyEdDSA:
		curve, err := resolveCurve(alg, key.Curve)
		if err != nil {
			return nil, err
		}
		return eddsaSign(curve, toBeSigned, key.D)
	case FamilyMLDSA:
		return mldsaSign(alg, toBeSigned, key.Priv, nil)
	case FamilyComposite:
		return compositeSign(alg, toBeSigned, key.Priv, nil)
	case FamilyRSAPSS:
		h, _ := alg.Hash()
		rsaPriv, err := key.toRSAPrivateKey()
		if err != nil {
			return nil, err
		}
		return rsaSign(h, rsaSchemePSS, rsaPriv, toBeSigned, salt)
	case FamilyRSAPKCS1:
		h, _ := alg.Hash()
		rsaPriv, err := key.toRSAPrivateKey()
		if err != nil {
			return nil, err
		}
		return rsaSign(h, rsaSchemePKCS1, rsaPriv, toBeSigned, nil)
	default:
		return nil, newErrorf("The COSE algorithm '%s' is not a signature algorithm!", alg.Name())
	}
}

func verifyWithKey(alg Algorithm, key *Key, toBeSigned, signature []byte) (bool, error) {
	if err := key.validateFor(alg, false); err != nil {
		return false, err
	}
	switch alg.Family() {
	case FamilyECDSA:
		curve, err := resolveCurve(alg, key.Curve)
		if err != nil {
			return false, err
		}
		h, _ := alg.Hash()
		msgHash := Digest(h, toBeSigned)
		pub, err := key.ec2UncompressedPublic()
		if err != nil {
			return false, err
		}
		return ecdsaVerify(curve, signature, msgHash, pub)
	case FamilyEdDSA:
		curve, err := resolveCurve(alg, key.Curve)
		if err != nil {
			return false, err
		}
		return eddsaVerify(curve, signature, toBeSigned, key.X)
	case FamilyMLDSA:
		return mldsaVerify(alg, signature, toBeSigned, key.Pub, nil)
	case FamilyComposite:
		return compositeVerify(alg, signature, toBeSigned, key.Pub, nil)
	case FamilyRSAPSS:
		h, _ := alg.Hash()
		rsaPub, err := key.toRSAPublicKey()
		if err != nil {
			return false, err
		}
		return rsaVerify(h, rsaSchemePSS, rsaPub, toBeSigned, signature)
	case FamilyRSAPKCS1:
		h, _ := alg.Hash()
		rsaPub, err := key.toRSAPublicKey()
		if err != nil {
			return false, err
		}
		return rsaVerify(h, rsaSchemePKCS1, rsaPub, toBeSigned, signature)
	default:
		return false, newErrorf("The COSE algorithm '%s' is not a signature algorithm!", alg.Name())
	}
}

func macWith(alg Algorithm, toBeMaced, key []byte) ([]byte, error) {
	if alg.Family() != FamilyHMAC {
		return nil, newErrorf("The COSE algorithm '%s' is not a MAC algorithm!", alg.Name())
	}
	h, _ := alg.Hash()
	tagSize, _ := alg.TagSize()
	return hmacTag(h, tagSize, key, toBeMaced), nil
}

func verifyMacWith(alg Algorithm, toBeMaced, tag, key []byte) (bool, error) {
	expected, err := macWith(alg, toBeMaced, key)
	if err != nil {
		return false, err
	}
	return TagsEqual(expected, tag), nil
}
