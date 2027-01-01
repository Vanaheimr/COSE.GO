// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"encoding/binary"
	"math/big"
)

// RSAMinimumModulusBits is the minimum RSA modulus bit length required by RFC 8230 §6.1.
const RSAMinimumModulusBits = 2048

type rsaScheme uint8

const (
	rsaSchemePSS rsaScheme = iota + 1
	rsaSchemePKCS1
)

// RSAOtherPrime represents one additional prime factor (r_i, d_i, t_i) for
// multi-prime RSA keys (RFC 8230 §4). All fields are secret and redacted in String/GoString.
type RSAOtherPrime struct {
	R []byte
	D []byte
	T []byte
}

func (RSAOtherPrime) String() string   { return "RSAOtherPrime{<redacted>}" }
func (RSAOtherPrime) GoString() string { return "cose.RSAOtherPrime{<redacted>}" }

type rsaPublicKey struct {
	n []byte
	e []byte
}

type rsaPrivateKey struct {
	n     []byte
	e     []byte
	d     []byte
	p     []byte
	q     []byte
	dp    []byte
	dq    []byte
	qInv  []byte
	other []RSAOtherPrime
}

var (
	digestInfoSHA256 = []byte{
		0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
		0x00, 0x04, 0x20,
	}
	digestInfoSHA384 = []byte{
		0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
		0x00, 0x04, 0x30,
	}
	digestInfoSHA512 = []byte{
		0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
		0x00, 0x04, 0x40,
	}
)

func digestInfoPrefix(h DigestAlgorithm) []byte {
	switch h {
	case DigestSHA256:
		return digestInfoSHA256
	case DigestSHA384:
		return digestInfoSHA384
	case DigestSHA512:
		return digestInfoSHA512
	default:
		return nil
	}
}

func rsaModulusOf(nBytes []byte) (*big.Int, int, int, error) {
	n := new(big.Int).SetBytes(nBytes)
	bits := n.BitLen()
	if bits < RSAMinimumModulusBits {
		return nil, 0, 0, newErrorf("An RSA key must have a modulus of at least %d bits [RFC 8230, Section 6.1], but this one has %d bits!",
			RSAMinimumModulusBits, bits)
	}
	octets := (bits + 7) / 8
	return n, bits, octets, nil
}

func i2osp(v *big.Int, length int) ([]byte, bool) {
	if v.Sign() < 0 {
		return nil, false
	}
	raw := v.Bytes()
	if len(raw) > length {
		return nil, false
	}
	out := make([]byte, length)
	copy(out[length-len(raw):], raw)
	return out, true
}

func mgf1(h DigestAlgorithm, seed []byte, length int) []byte {
	out := make([]byte, 0, length+h.OutputLen())
	buf := make([]byte, len(seed)+4)
	copy(buf, seed)
	var counter uint32
	for len(out) < length {
		binary.BigEndian.PutUint32(buf[len(seed):], counter)
		out = append(out, Digest(h, buf)...)
		counter++
	}
	return out[:length]
}

func pkcs1Encode(h DigestAlgorithm, message []byte, emLen int) ([]byte, error) {
	prefix := digestInfoPrefix(h)
	mHash := Digest(h, message)
	tLen := len(prefix) + len(mHash)
	if emLen < tLen+11 {
		return nil, newErrorf("An RSASSA-PKCS1-v1_5 signature with %s needs a larger modulus!", h.Name())
	}
	psLen := emLen - tLen - 3
	em := make([]byte, emLen)
	em[0] = 0x00
	em[1] = 0x01
	for i := 0; i < psLen; i++ {
		em[2+i] = 0xFF
	}
	em[2+psLen] = 0x00
	copy(em[3+psLen:], prefix)
	copy(em[3+psLen+len(prefix):], mHash)
	return em, nil
}

func pssEncode(h DigestAlgorithm, message, salt []byte, emBits int) ([]byte, error) {
	emLen := (emBits + 7) / 8
	mHash := Digest(h, message)
	hLen := len(mHash)
	if emLen < hLen+len(salt)+2 {
		return nil, newErrorf("An RSASSA-PSS signature with %s needs a larger modulus!", h.Name())
	}
	mPrime := make([]byte, 8+hLen+len(salt))
	copy(mPrime[8:], mHash)
	copy(mPrime[8+hLen:], salt)
	hashVal := Digest(h, mPrime)

	dbLen := emLen - hLen - 1
	db := make([]byte, dbLen)
	db[dbLen-len(salt)-1] = 0x01
	copy(db[dbLen-len(salt):], salt)

	dbMask := mgf1(h, hashVal, dbLen)
	for i := range db {
		db[i] ^= dbMask[i]
	}
	unused := 8*emLen - emBits
	if unused > 0 {
		db[0] &= 0xFF >> unused
	}

	em := make([]byte, emLen)
	copy(em, db)
	copy(em[dbLen:], hashVal)
	em[emLen-1] = 0xBC
	return em, nil
}

func pssVerify(h DigestAlgorithm, message, em []byte, saltLen, emBits int) bool {
	emLen := (emBits + 7) / 8
	mHash := Digest(h, message)
	hLen := len(mHash)
	if len(em) != emLen || emLen < hLen+saltLen+2 {
		return false
	}
	if em[emLen-1] != 0xBC {
		return false
	}
	dbLen := emLen - hLen - 1
	maskedDB := em[:dbLen]
	hashVal := em[dbLen : emLen-1]

	unused := 8*emLen - emBits
	if unused > 0 && (maskedDB[0]&^(byte(0xFF)>>unused)) != 0 {
		return false
	}
	dbMask := mgf1(h, hashVal, dbLen)
	db := make([]byte, dbLen)
	for i := range db {
		db[i] = maskedDB[i] ^ dbMask[i]
	}
	if unused > 0 {
		db[0] &= 0xFF >> unused
	}
	psLen := dbLen - saltLen - 1
	for i := 0; i < psLen; i++ {
		if db[i] != 0x00 {
			return false
		}
	}
	if db[psLen] != 0x01 {
		return false
	}
	salt := db[psLen+1:]
	mPrime := make([]byte, 8+hLen+len(salt))
	copy(mPrime[8:], mHash)
	copy(mPrime[8+hLen:], salt)
	hPrime := Digest(h, mPrime)
	return TagsEqual(hPrime, hashVal)
}

func crtExponentiate(key rsaPrivateKey, m, n *big.Int) (*big.Int, error) {
	p := new(big.Int).SetBytes(key.p)
	q := new(big.Int).SetBytes(key.q)
	dp := new(big.Int).SetBytes(key.dp)
	dq := new(big.Int).SetBytes(key.dq)
	qInv := new(big.Int).SetBytes(key.qInv)

	if p.Sign() == 0 || q.Sign() == 0 {
		return nil, newError("RSA prime factors must be non-zero!")
	}
	product := new(big.Int).Mul(p, q)
	for _, other := range key.other {
		r := new(big.Int).SetBytes(other.R)
		if r.Sign() == 0 {
			return nil, newError("Multi-prime RSA factor must be non-zero!")
		}
		product.Mul(product, r)
	}
	if product.Cmp(n) != 0 {
		return nil, newError("The prime factors of this RSA private key do not multiply to its modulus!")
	}

	m1 := new(big.Int).Exp(new(big.Int).Mod(m, p), dp, p)
	m2 := new(big.Int).Exp(new(big.Int).Mod(m, q), dq, q)

	diff := new(big.Int).Sub(m1, new(big.Int).Mod(m2, p))
	if diff.Sign() < 0 {
		diff.Add(diff, p)
	}
	h := new(big.Int).Mul(diff, qInv)
	h.Mod(h, p)
	s := new(big.Int).Add(m2, new(big.Int).Mul(q, h))

	rProd := new(big.Int).Set(p)
	for idx, other := range key.other {
		ri := new(big.Int).SetBytes(other.R)
		di := new(big.Int).SetBytes(other.D)
		ti := new(big.Int).SetBytes(other.T)

		mi := new(big.Int).Exp(new(big.Int).Mod(m, ri), di, ri)
		if idx == 0 {
			rProd.Mul(rProd, q)
		} else {
			rProd.Mul(rProd, new(big.Int).SetBytes(key.other[idx-1].R))
		}
		diffI := new(big.Int).Sub(mi, new(big.Int).Mod(s, ri))
		if diffI.Sign() < 0 {
			diffI.Add(diffI, ri)
		}
		hi := new(big.Int).Mul(diffI, ti)
		hi.Mod(hi, ri)
		s.Add(s, new(big.Int).Mul(rProd, hi))
	}
	return s, nil
}

func rsaSign(h DigestAlgorithm, scheme rsaScheme, key rsaPrivateKey, message, salt []byte) ([]byte, error) {
	n, bits, octets, err := rsaModulusOf(key.n)
	if err != nil {
		return nil, err
	}
	hLen := h.OutputLen()
	if salt != nil && len(salt) != hLen {
		return nil, newErrorf("The salt of an RSASSA-PSS signature with %s must be %d bytes long [RFC 8230, Section 2], but a %d-byte salt was given!",
			h.Name(), hLen, len(salt))
	}
	var em []byte
	switch scheme {
	case rsaSchemePSS:
		useSalt := salt
		if useSalt == nil {
			useSalt = make([]byte, hLen)
		}
		em, err = pssEncode(h, message, useSalt, bits-1)
	case rsaSchemePKCS1:
		em, err = pkcs1Encode(h, message, octets)
	}
	if err != nil {
		return nil, err
	}
	m := new(big.Int).SetBytes(em)
	if m.Cmp(n) >= 0 {
		return nil, newError("RSA message representative is out of range!")
	}
	s, err := crtExponentiate(key, m, n)
	if err != nil {
		return nil, err
	}
	// Boneh-DeMillo-Lipton fault check: verify s^e == m (mod n).
	e := new(big.Int).SetBytes(key.e)
	if e.Cmp(big.NewInt(3)) < 0 || e.Bit(0) == 0 {
		return nil, newError("RSA public exponent must be an odd integer >= 3!")
	}
	check := new(big.Int).Exp(s, e, n)
	if check.Cmp(m) != 0 {
		return nil, newError("RSA CRT self-verification failed (inconsistent private key parameters)!")
	}
	sig, ok := i2osp(s, octets)
	if !ok {
		return nil, newError("RSA signature integer exceeded modulus width!")
	}
	return sig, nil
}

func rsaVerify(h DigestAlgorithm, scheme rsaScheme, key rsaPublicKey, message, signature []byte) (bool, error) {
	n, bits, octets, err := rsaModulusOf(key.n)
	if err != nil {
		return false, err
	}
	e := new(big.Int).SetBytes(key.e)
	if e.Cmp(big.NewInt(3)) < 0 || e.Bit(0) == 0 {
		return false, newError("RSA public exponent must be an odd integer >= 3!")
	}
	if len(signature) != octets {
		return false, nil
	}
	s := new(big.Int).SetBytes(signature)
	if s.Cmp(n) >= 0 {
		return false, nil
	}
	m := new(big.Int).Exp(s, e, n)
	em, ok := i2osp(m, octets)
	if !ok {
		return false, nil
	}
	switch scheme {
	case rsaSchemePSS:
		return pssVerify(h, message, em, h.OutputLen(), bits-1), nil
	case rsaSchemePKCS1:
		expected, err := pkcs1Encode(h, message, octets)
		if err != nil {
			return false, err
		}
		return TagsEqual(em, expected), nil
	default:
		return false, nil
	}
}
