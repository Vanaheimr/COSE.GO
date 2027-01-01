// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
	"golang.org/x/crypto/chacha20poly1305"
)

// AEADNonceSize is the standard 96-bit (12-byte) nonce size for AES-GCM and ChaCha20/Poly1305.
const AEADNonceSize = 12

func hmacRaw(alg DigestAlgorithm, key, data []byte) []byte {
	m := hmac.New(alg.newHash, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func hmacTag(alg DigestAlgorithm, tagSize int, key, data []byte) []byte {
	full := hmacRaw(alg, key, data)
	return full[:tagSize]
}

// HKDF implements RFC 5869 HKDF-Extract + HKDF-Expand for SHA-2 digests.
func hkdfDerive(alg DigestAlgorithm, ikm, salt, info []byte, length int) ([]byte, error) {
	hLen := alg.OutputLen()
	if length <= 0 || length > 255*hLen {
		return nil, newErrorf("HKDF output length %d is out of range!", length)
	}
	actualSalt := salt
	if len(actualSalt) == 0 {
		actualSalt = make([]byte, hLen)
	}
	prk := hmacRaw(alg, actualSalt, ikm)

	okm := make([]byte, 0, length+hLen)
	var prev []byte
	for counter := byte(1); len(okm) < length; counter++ {
		buf := make([]byte, 0, len(prev)+len(info)+1)
		buf = append(buf, prev...)
		buf = append(buf, info...)
		buf = append(buf, counter)
		prev = hmacRaw(alg, prk, buf)
		okm = append(okm, prev...)
	}
	return okm[:length], nil
}

func aesGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != AEADNonceSize {
		return nil, newErrorf("AES-GCM requires a %d-byte nonce, got %d!", AEADNonceSize, len(nonce))
	}
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, newErrorf("AES-GCM requires a 16, 24, or 32-byte key, got %d!", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, wrapError("Invalid AES-GCM key", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, wrapError("AES-GCM initialization failed", err)
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func aesGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, bool, error) {
	if len(nonce) != AEADNonceSize {
		return nil, false, newErrorf("AES-GCM requires a %d-byte nonce, got %d!", AEADNonceSize, len(nonce))
	}
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, false, newErrorf("AES-GCM requires a 16, 24, or 32-byte key, got %d!", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, wrapError("Invalid AES-GCM key", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false, wrapError("AES-GCM initialization failed", err)
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, false, nil
	}
	if pt == nil {
		pt = []byte{}
	}
	return pt, true, nil
}

func chachaPolyEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, newErrorf("ChaCha20/Poly1305 requires a %d-byte key, got %d!", chacha20poly1305.KeySize, len(key))
	}
	if len(nonce) != AEADNonceSize {
		return nil, newErrorf("ChaCha20/Poly1305 requires a %d-byte nonce, got %d!", AEADNonceSize, len(nonce))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, wrapError("Invalid ChaCha20/Poly1305 key", err)
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func chachaPolyDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, bool, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, false, newErrorf("ChaCha20/Poly1305 requires a %d-byte key, got %d!", chacha20poly1305.KeySize, len(key))
	}
	if len(nonce) != AEADNonceSize {
		return nil, false, newErrorf("ChaCha20/Poly1305 requires a %d-byte nonce, got %d!", AEADNonceSize, len(nonce))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, false, wrapError("Invalid ChaCha20/Poly1305 key", err)
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, false, nil
	}
	if pt == nil {
		pt = []byte{}
	}
	return pt, true, nil
}

var aesKWDefaultIV = [8]byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// aesKeyWrap implements RFC 3394 AES Key Wrap for 16, 24, or 32-byte KEKs.
func aesKeyWrap(kek, plaintextKey []byte) ([]byte, error) {
	if len(plaintextKey) < 16 || len(plaintextKey)%8 != 0 {
		return nil, newErrorf("AES key wrap requires plaintext to be a multiple of 8 bytes and at least 16 bytes, got %d!", len(plaintextKey))
	}
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, newErrorf("AES key wrap requires a 16, 24, or 32-byte KEK, got %d!", len(kek))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, wrapError("Invalid AES KEK", err)
	}
	n := len(plaintextKey) / 8
	a := aesKWDefaultIV
	r := make([][8]byte, n)
	for i := 0; i < n; i++ {
		copy(r[i][:], plaintextKey[i*8:(i+1)*8])
	}
	var buf [16]byte
	for j := 0; j < 6; j++ {
		for i := 0; i < n; i++ {
			copy(buf[:8], a[:])
			copy(buf[8:], r[i][:])
			block.Encrypt(buf[:], buf[:])
			t := uint64(n*j + i + 1)
			msb := binary.BigEndian.Uint64(buf[:8]) ^ t
			binary.BigEndian.PutUint64(a[:], msb)
			copy(r[i][:], buf[8:])
		}
	}
	out := make([]byte, (n+1)*8)
	copy(out[:8], a[:])
	for i := 0; i < n; i++ {
		copy(out[(i+1)*8:(i+2)*8], r[i][:])
	}
	return out, nil
}

// aesKeyUnwrap implements RFC 3394 AES Key Unwrap. Returns (nil, false) on integrity failure.
func aesKeyUnwrap(kek, wrapped []byte) ([]byte, bool) {
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, false
	}
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, false
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, false
	}
	n := len(wrapped)/8 - 1
	var a [8]byte
	copy(a[:], wrapped[:8])
	r := make([][8]byte, n)
	for i := 0; i < n; i++ {
		copy(r[i][:], wrapped[(i+1)*8:(i+2)*8])
	}
	var buf [16]byte
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			t := uint64(n*j + i + 1)
			msb := binary.BigEndian.Uint64(a[:]) ^ t
			binary.BigEndian.PutUint64(buf[:8], msb)
			copy(buf[8:], r[i][:])
			block.Decrypt(buf[:], buf[:])
			copy(a[:], buf[:8])
			copy(r[i][:], buf[8:])
		}
	}
	if subtle.ConstantTimeCompare(a[:], aesKWDefaultIV[:]) != 1 {
		return nil, false
	}
	out := make([]byte, n*8)
	for i := 0; i < n; i++ {
		copy(out[i*8:(i+1)*8], r[i][:])
	}
	return out, true
}

// PartyNonce is either a byte string or an integer in COSE_KDF_Context (RFC 9053 §5.2).
type PartyNonce struct {
	IsInt bool
	Bytes []byte
	Int   int64
}

// PartyInfo holds PartyU or PartyV metadata for COSE_KDF_Context (RFC 9053 §5.2).
type PartyInfo struct {
	Identity []byte
	Nonce    *PartyNonce
	Other    []byte
}

func (p PartyInfo) isEmpty() bool {
	return p.Identity == nil && p.Nonce == nil && p.Other == nil
}

func (p PartyInfo) toCBOR() mcbor.Value {
	idVal := mcbor.NullValue()
	if p.Identity != nil {
		idVal = mcbor.BytesValue(p.Identity)
	}
	nonceVal := mcbor.NullValue()
	if p.Nonce != nil {
		if p.Nonce.IsInt {
			nonceVal = mcbor.Int64Value(p.Nonce.Int)
		} else {
			nonceVal = mcbor.BytesValue(p.Nonce.Bytes)
		}
	}
	otherVal := mcbor.NullValue()
	if p.Other != nil {
		otherVal = mcbor.BytesValue(p.Other)
	}
	return mcbor.ArrayValue([]mcbor.Value{idVal, nonceVal, otherVal})
}

// KDFContextParts specifies inputs to COSE_KDF_Context (RFC 9053 §5.2).
type KDFContextParts struct {
	AlgorithmID    int64
	KeyLengthBytes int
	ProtectedBytes []byte
	PartyU         *PartyInfo
	PartyV         *PartyInfo
}

// EncodeKDFContext builds the CBOR-encoded COSE_KDF_Context (RFC 9053 §5.2).
func EncodeKDFContext(parts KDFContextParts) ([]byte, error) {
	var pu, pv PartyInfo
	if parts.PartyU != nil {
		pu = *parts.PartyU
	}
	if parts.PartyV != nil {
		pv = *parts.PartyV
	}
	prot := parts.ProtectedBytes
	if prot == nil {
		prot = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.Int64Value(parts.AlgorithmID),
		pu.toCBOR(),
		pv.toCBOR(),
		mcbor.ArrayValue([]mcbor.Value{
			mcbor.Uint64Value(uint64(parts.KeyLengthBytes) * 8),
			mcbor.BytesValue(prot),
		}),
	})
	return encodePreserve(v)
}

// ECDHSharedSecret computes the raw ECDH shared secret between a private key
// and peer public key on the same EC2, X25519, or X448 curve.
func ECDHSharedSecret(privKey, pubKey *Key) ([]byte, error) {
	if privKey == nil || pubKey == nil {
		return nil, newError("ECDH keys must not be nil!")
	}
	curve, err := requireAgreementCurve(privKey, "The private key")
	if err != nil {
		return nil, err
	}
	pubCurve, err := requireAgreementCurve(pubKey, "The public key")
	if err != nil {
		return nil, err
	}
	if pubCurve != curve {
		return nil, newErrorf("The two keys are on different curves ('%s' and '%s')!", curve.Name(), pubCurve.Name())
	}
	privBytes, err := privKey.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	pubBytes, err := pubKey.publicKeyBytes()
	if err != nil {
		return nil, err
	}
	return ecdhSharedSecret(curve, privBytes, pubBytes)
}

func ecdhSharedSecret(curve Curve, privBytes, pubBytes []byte) ([]byte, error) {
	if curve.KeyType() == KeyTypeEC2 {
		return ec2ECDHSecret(curve, privBytes, pubBytes)
	}
	return montgomeryECDHSecret(curve, privBytes, pubBytes)
}
