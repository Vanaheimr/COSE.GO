// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"crypto/ed25519"
	"crypto/sha512"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	mldsaSeedSize        = mldsa44.SeedSize // 32
	mldsa44PublicKeySize = mldsa44.PublicKeySize
	mldsa65PublicKeySize = mldsa65.PublicKeySize
	mldsa87PublicKeySize = mldsa87.PublicKeySize

	compositeMLDSA44Ed25519PubSize  = mldsa44.PublicKeySize + ed25519.PublicKeySize // 1312 + 32 = 1344
	compositeMLDSA44Ed25519PrivSize = mldsaSeedSize + ed25519.SeedSize              // 32 + 32 = 64
	compositeMLDSA44Ed25519SigSize  = mldsa44.SignatureSize + ed25519.SignatureSize // 2420 + 64 = 2484
)

// RFC 10073 §4.1 domain separator prefix for CompositeAlgorithmSignatures2025.
var compositePrefix = []byte("CompositeAlgorithmSignatures2025")

// DER encoding of OID 1.3.6.1.5.5.7.6.39 (id-MLDSA44-Ed25519-SHA512, RFC 10073 §7).
var compositeLabelMLDSA44Ed25519 = []byte{
	0x06, 0x0b, 0x60, 0x86, 0x48, 0x01, 0x86, 0xfa, 0x6b, 0x50, 0x07, 0x06, 0x27,
}

func mldsaPublicKeyFor(alg Algorithm, seed []byte) ([]byte, error) {
	if len(seed) != mldsaSeedSize {
		return nil, newErrorf("ML-DSA private seed must be %d bytes, got %d!", mldsaSeedSize, len(seed))
	}
	var s [mldsaSeedSize]byte
	copy(s[:], seed)
	switch alg {
	case AlgMLDSA44:
		pk, _ := mldsa44.NewKeyFromSeed(&s)
		return pk.Bytes(), nil
	case AlgMLDSA65:
		pk, _ := mldsa65.NewKeyFromSeed(&s)
		return pk.Bytes(), nil
	case AlgMLDSA87:
		pk, _ := mldsa87.NewKeyFromSeed(&s)
		return pk.Bytes(), nil
	default:
		return nil, newErrorf("The algorithm '%s' is not a standalone ML-DSA algorithm!", alg.Name())
	}
}

func mldsaSign(alg Algorithm, message, seed, ctx []byte) ([]byte, error) {
	if len(seed) != mldsaSeedSize {
		return nil, newErrorf("ML-DSA private seed must be %d bytes, got %d!", mldsaSeedSize, len(seed))
	}
	if len(ctx) > 255 {
		return nil, newError("ML-DSA context must be at most 255 bytes!")
	}
	var s [mldsaSeedSize]byte
	copy(s[:], seed)
	switch alg {
	case AlgMLDSA44:
		_, sk := mldsa44.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(sk, message, ctx, false, sig); err != nil {
			return nil, wrapError("ML-DSA-44 signing failed", err)
		}
		return sig, nil
	case AlgMLDSA65:
		_, sk := mldsa65.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(sk, message, ctx, false, sig); err != nil {
			return nil, wrapError("ML-DSA-65 signing failed", err)
		}
		return sig, nil
	case AlgMLDSA87:
		_, sk := mldsa87.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(sk, message, ctx, false, sig); err != nil {
			return nil, wrapError("ML-DSA-87 signing failed", err)
		}
		return sig, nil
	default:
		return nil, newErrorf("The algorithm '%s' is not a standalone ML-DSA algorithm!", alg.Name())
	}
}

func mldsaVerify(alg Algorithm, sig, message, pubKey, ctx []byte) (bool, error) {
	if len(ctx) > 255 {
		return false, nil
	}
	switch alg {
	case AlgMLDSA44:
		if len(pubKey) != mldsa44.PublicKeySize || len(sig) != mldsa44.SignatureSize {
			return false, nil
		}
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, nil
		}
		return mldsa44.Verify(&pk, message, ctx, sig), nil
	case AlgMLDSA65:
		if len(pubKey) != mldsa65.PublicKeySize || len(sig) != mldsa65.SignatureSize {
			return false, nil
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, nil
		}
		return mldsa65.Verify(&pk, message, ctx, sig), nil
	case AlgMLDSA87:
		if len(pubKey) != mldsa87.PublicKeySize || len(sig) != mldsa87.SignatureSize {
			return false, nil
		}
		var pk mldsa87.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false, nil
		}
		return mldsa87.Verify(&pk, message, ctx, sig), nil
	default:
		return false, newErrorf("The algorithm '%s' is not a standalone ML-DSA algorithm!", alg.Name())
	}
}

func compositeMessagePrime(label, ctx, message []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, newError("Composite signature context must be at most 255 bytes!")
	}
	ph := sha512.Sum512(message)
	out := make([]byte, 0, len(compositePrefix)+len(label)+1+len(ctx)+len(ph))
	out = append(out, compositePrefix...)
	out = append(out, label...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, ph[:]...)
	return out, nil
}

func compositePublicKeyFor(alg Algorithm, privKey []byte) ([]byte, error) {
	if alg != AlgMLDSA44Ed25519 {
		return nil, newErrorf("Unsupported composite algorithm '%s'!", alg.Name())
	}
	if len(privKey) != compositeMLDSA44Ed25519PrivSize {
		return nil, newErrorf("ML-DSA-44-Ed25519 private key must be %d bytes, got %d!",
			compositeMLDSA44Ed25519PrivSize, len(privKey))
	}
	pqPub, err := mldsaPublicKeyFor(AlgMLDSA44, privKey[:mldsaSeedSize])
	if err != nil {
		return nil, err
	}
	edPub, err := eddsaPublicKeyFor(CurveEd25519, privKey[mldsaSeedSize:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(pqPub)+len(edPub))
	out = append(out, pqPub...)
	out = append(out, edPub...)
	return out, nil
}

func compositeSign(alg Algorithm, message, privKey, ctx []byte) ([]byte, error) {
	if alg != AlgMLDSA44Ed25519 {
		return nil, newErrorf("Unsupported composite algorithm '%s'!", alg.Name())
	}
	if len(privKey) != compositeMLDSA44Ed25519PrivSize {
		return nil, newErrorf("ML-DSA-44-Ed25519 private key must be %d bytes, got %d!",
			compositeMLDSA44Ed25519PrivSize, len(privKey))
	}
	label := compositeLabelMLDSA44Ed25519
	mPrime, err := compositeMessagePrime(label, ctx, message)
	if err != nil {
		return nil, err
	}
	pqSig, err := mldsaSign(AlgMLDSA44, mPrime, privKey[:mldsaSeedSize], label)
	if err != nil {
		return nil, err
	}
	edSig, err := eddsaSign(CurveEd25519, mPrime, privKey[mldsaSeedSize:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(pqSig)+len(edSig))
	out = append(out, pqSig...)
	out = append(out, edSig...)
	return out, nil
}

func compositeVerify(alg Algorithm, sig, message, pubKey, ctx []byte) (bool, error) {
	if alg != AlgMLDSA44Ed25519 {
		return false, newErrorf("Unsupported composite algorithm '%s'!", alg.Name())
	}
	if len(pubKey) != compositeMLDSA44Ed25519PubSize || len(sig) != compositeMLDSA44Ed25519SigSize {
		return false, nil
	}
	label := compositeLabelMLDSA44Ed25519
	mPrime, err := compositeMessagePrime(label, ctx, message)
	if err != nil {
		return false, nil
	}
	pqOK, err := mldsaVerify(AlgMLDSA44, sig[:mldsa44.SignatureSize], mPrime, pubKey[:mldsa44.PublicKeySize], label)
	if err != nil || !pqOK {
		return false, err
	}
	edOK, err := eddsaVerify(CurveEd25519, sig[mldsa44.SignatureSize:], mPrime, pubKey[mldsa44.PublicKeySize:])
	if err != nil || !edOK {
		return false, err
	}
	return true, nil
}
