// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/sign/ed448"
)

// The 8 small-order points on Ed25519 (order 1, 2, 4, 8), plus the two
// non-canonical x=0 encodings with the sign bit set (RFC 8032 §5.1.3).
var ed25519WeakPoints = [10][32]byte{
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
}

// isWeakEd448Point reports whether encoded is one of the 4 small-order points
// on Ed448: (0, 1), (0, p-1), (1, 0), (-1, 0) (plus non-canonical x=0 sign bit).
func isWeakEd448Point(encoded []byte) bool {
	if len(encoded) != 57 {
		return true
	}
	// Check (0, 1) and (±1, 0): bytes 1..55 are all zero, byte 0 is 0x00 or 0x01.
	restZero := true
	for i := 1; i < 56; i++ {
		if encoded[i] != 0 {
			restZero = false
			break
		}
	}
	if restZero && (encoded[0] == 0x00 || encoded[0] == 0x01) {
		return true
	}
	// Check (0, p-1): byte 0 == 0xfe, bytes 1..27 == 0xff, byte 28 == 0xfe, bytes 29..55 == 0xff.
	if encoded[0] == 0xfe && encoded[28] == 0xfe {
		match := true
		for i := 1; i < 28; i++ {
			if encoded[i] != 0xff {
				match = false
				break
			}
		}
		if match {
			for i := 29; i < 56; i++ {
				if encoded[i] != 0xff {
					match = false
					break
				}
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isWeakEd25519Point(encoded []byte) bool {
	if len(encoded) != 32 {
		return true
	}
	for i := range ed25519WeakPoints {
		if bytes.Equal(encoded, ed25519WeakPoints[i][:]) {
			return true
		}
	}
	return false
}

// isCanonicalEd25519Y checks that the 255-bit little-endian y coordinate
// is strictly less than p = 2^255 - 19 (RFC 8032 §5.1.3).
func isCanonicalEd25519Y(encoded []byte) bool {
	if len(encoded) != 32 {
		return false
	}
	if encoded[31]&0x7f != 0x7f {
		return true
	}
	for i := 1; i < 31; i++ {
		if encoded[i] != 0xff {
			return true
		}
	}
	return encoded[0] < 0xed
}

// isCanonicalEd448Y checks RFC 8032 §5.2.3:
// - unused bits 448..454 (byte[56] & 0x7f) must be zero,
// - y < p = 2^448 - 2^224 - 1.
func isCanonicalEd448Y(encoded []byte) bool {
	if len(encoded) != 57 {
		return false
	}
	if encoded[56]&0x7f != 0 {
		return false
	}
	// p = 0x ff..ff (bytes 29..55), 0xfe (byte 28), 0xff..ff (bytes 0..27) in LE.
	for i := 55; i >= 29; i-- {
		if encoded[i] != 0xff {
			return true
		}
	}
	if encoded[28] < 0xfe {
		return true
	}
	if encoded[28] > 0xfe {
		return false
	}
	for i := 27; i >= 0; i-- {
		if encoded[i] != 0xff {
			return true
		}
	}
	// Equal to p -> non-canonical.
	return false
}

func eddsaSignatureSize(curve Curve) (int, error) {
	switch curve {
	case CurveEd25519:
		return 64, nil
	case CurveEd448:
		return 114, nil
	default:
		return 0, newErrorf("The curve '%s' is not an EdDSA signature curve!", curve.Name())
	}
}

func eddsaSign(curve Curve, message, privKey []byte) ([]byte, error) {
	switch curve {
	case CurveEd25519:
		if len(privKey) != ed25519.SeedSize {
			return nil, newErrorf("Ed25519 private key must be %d bytes, got %d!", ed25519.SeedSize, len(privKey))
		}
		sk := ed25519.NewKeyFromSeed(privKey)
		return ed25519.Sign(sk, message), nil
	case CurveEd448:
		if len(privKey) != ed448.SeedSize {
			return nil, newErrorf("Ed448 private key must be %d bytes, got %d!", ed448.SeedSize, len(privKey))
		}
		sk := ed448.NewKeyFromSeed(privKey)
		return ed448.Sign(sk, message, ""), nil
	default:
		return nil, newErrorf("The curve '%s' is not an EdDSA signature curve!", curve.Name())
	}
}

func eddsaVerify(curve Curve, sig, message, pubKey []byte) (bool, error) {
	expected, err := eddsaSignatureSize(curve)
	if err != nil {
		return false, err
	}
	if len(sig) != expected {
		return false, newErrorf("An EdDSA signature on '%s' must be %d bytes wide, but was %d bytes wide!",
			curve.Name(), expected, len(sig))
	}
	switch curve {
	case CurveEd25519:
		if len(pubKey) != ed25519.PublicKeySize {
			return false, nil
		}
		if !isCanonicalEd25519Y(pubKey) || !isCanonicalEd25519Y(sig[:32]) {
			return false, nil
		}
		if isWeakEd25519Point(pubKey) || isWeakEd25519Point(sig[:32]) {
			return false, nil
		}
		return ed25519.Verify(ed25519.PublicKey(pubKey), message, sig), nil
	case CurveEd448:
		if len(pubKey) != ed448.PublicKeySize {
			return false, nil
		}
		if !isCanonicalEd448Y(pubKey) || !isCanonicalEd448Y(sig[:57]) {
			return false, nil
		}
		if isWeakEd448Point(pubKey) {
			return false, nil
		}
		return ed448.Verify(ed448.PublicKey(pubKey), message, sig, ""), nil
	default:
		return false, newErrorf("The curve '%s' is not an EdDSA signature curve!", curve.Name())
	}
}

func eddsaPublicKeyFor(curve Curve, privKey []byte) ([]byte, error) {
	switch curve {
	case CurveEd25519:
		if len(privKey) != ed25519.SeedSize {
			return nil, newErrorf("Ed25519 private key must be %d bytes, got %d!", ed25519.SeedSize, len(privKey))
		}
		sk := ed25519.NewKeyFromSeed(privKey)
		pub := sk.Public().(ed25519.PublicKey)
		return bytes.Clone(pub), nil
	case CurveEd448:
		if len(privKey) != ed448.SeedSize {
			return nil, newErrorf("Ed448 private key must be %d bytes, got %d!", ed448.SeedSize, len(privKey))
		}
		sk := ed448.NewKeyFromSeed(privKey)
		pub := sk.Public().(ed448.PublicKey)
		return bytes.Clone(pub), nil
	default:
		return nil, newErrorf("The curve '%s' is not an EdDSA signature curve!", curve.Name())
	}
}

func montgomeryPublicKeyFor(curve Curve, privKey []byte) ([]byte, error) {
	switch curve {
	case CurveX25519:
		if len(privKey) != 32 {
			return nil, newErrorf("X25519 private key must be 32 bytes, got %d!", len(privKey))
		}
		sk, err := ecdh.X25519().NewPrivateKey(privKey)
		if err != nil {
			return nil, wrapError("Invalid X25519 private key", err)
		}
		return sk.PublicKey().Bytes(), nil
	case CurveX448:
		if len(privKey) != x448.Size {
			return nil, newErrorf("X448 private key must be %d bytes, got %d!", x448.Size, len(privKey))
		}
		var sec, pub x448.Key
		copy(sec[:], privKey)
		x448.KeyGen(&pub, &sec)
		return bytes.Clone(pub[:]), nil
	default:
		return nil, newErrorf("The curve '%s' is not a Montgomery key agreement curve!", curve.Name())
	}
}

func montgomeryECDHSecret(curve Curve, privKey, pubKey []byte) ([]byte, error) {
	switch curve {
	case CurveX25519:
		if len(privKey) != 32 {
			return nil, newErrorf("X25519 private key must be 32 bytes, got %d!", len(privKey))
		}
		if len(pubKey) != 32 {
			return nil, newErrorf("X25519 public key must be 32 bytes, got %d!", len(pubKey))
		}
		sk, err := ecdh.X25519().NewPrivateKey(privKey)
		if err != nil {
			return nil, wrapError("Invalid X25519 private key", err)
		}
		pk, err := ecdh.X25519().NewPublicKey(pubKey)
		if err != nil {
			return nil, wrapError("Invalid X25519 public key", err)
		}
		secret, err := sk.ECDH(pk)
		if err != nil {
			return nil, newError("The X25519 shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!")
		}
		return secret, nil
	case CurveX448:
		if len(privKey) != x448.Size {
			return nil, newErrorf("X448 private key must be %d bytes, got %d!", x448.Size, len(privKey))
		}
		if len(pubKey) != x448.Size {
			return nil, newErrorf("X448 public key must be %d bytes, got %d!", x448.Size, len(pubKey))
		}
		var sec, pub, shared x448.Key
		copy(sec[:], privKey)
		copy(pub[:], pubKey)
		if !x448.Shared(&shared, &sec, &pub) {
			return nil, newError("The X448 shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!")
		}
		allZero := true
		for _, b := range shared {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return nil, newError("The X448 shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!")
		}
		return bytes.Clone(shared[:]), nil
	default:
		return nil, newErrorf("The curve '%s' is not a Montgomery key agreement curve!", curve.Name())
	}
}
