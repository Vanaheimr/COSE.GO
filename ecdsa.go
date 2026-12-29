// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sync"
)

type ecDomain struct {
	p, a, b, gx, gy, n *big.Int
	fieldSize          int
	orderSize          int
}

var (
	ecDomainCache sync.Map // map[Curve]*ecDomain
	bigZero       = big.NewInt(0)
	bigOne        = big.NewInt(1)
	bigTwo        = big.NewInt(2)
	bigThree      = big.NewInt(3)
	bigFour       = big.NewInt(4)
	bigEight      = big.NewInt(8)
)

func mustHexBig(s string) *big.Int {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return new(big.Int).SetBytes(b)
}

func getECDomain(curve Curve) (*ecDomain, error) {
	if cached, ok := ecDomainCache.Load(curve); ok {
		return cached.(*ecDomain), nil
	}
	params, ok := curve.WeierstrassParams()
	if !ok {
		return nil, newErrorf("The elliptic curve '%s' is not an EC2 Weierstrass curve!", curve.Name())
	}
	d := &ecDomain{
		p:         mustHexBig(params.PHex),
		a:         mustHexBig(params.AHex),
		b:         mustHexBig(params.BHex),
		gx:        mustHexBig(params.GxHex),
		gy:        mustHexBig(params.GyHex),
		n:         mustHexBig(params.NHex),
		fieldSize: curve.FieldSize(),
		orderSize: curve.OrderSize(),
	}
	ecDomainCache.Store(curve, d)
	return d, nil
}

type jacPoint struct {
	x, y, z *big.Int
}

func (d *ecDomain) infinity() jacPoint {
	return jacPoint{x: new(big.Int), y: big.NewInt(1), z: new(big.Int)}
}

func (d *ecDomain) generator() jacPoint {
	return jacPoint{x: new(big.Int).Set(d.gx), y: new(big.Int).Set(d.gy), z: big.NewInt(1)}
}

func (d *ecDomain) modAdd(a, b *big.Int) *big.Int {
	r := new(big.Int).Add(a, b)
	if r.Cmp(d.p) >= 0 {
		r.Sub(r, d.p)
	}
	return r
}

func (d *ecDomain) modSub(a, b *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	if r.Sign() < 0 {
		r.Add(r, d.p)
	}
	return r
}

func (d *ecDomain) modMul(a, b *big.Int) *big.Int {
	r := new(big.Int).Mul(a, b)
	return r.Mod(r, d.p)
}

func (d *ecDomain) modSq(a *big.Int) *big.Int {
	r := new(big.Int).Mul(a, a)
	return r.Mod(r, d.p)
}

func (d *ecDomain) double(pt jacPoint) jacPoint {
	if pt.z.Sign() == 0 || pt.y.Sign() == 0 {
		return d.infinity()
	}
	y2 := d.modSq(pt.y)
	s := d.modMul(bigFour, d.modMul(pt.x, y2))
	z2 := d.modSq(pt.z)
	z4 := d.modSq(z2)
	x2 := d.modSq(pt.x)
	m := d.modAdd(d.modMul(bigThree, x2), d.modMul(d.a, z4))

	x3 := d.modSub(d.modSq(m), d.modAdd(s, s))
	y4 := d.modSq(y2)
	y3 := d.modSub(d.modMul(m, d.modSub(s, x3)), d.modMul(bigEight, y4))
	z3 := d.modMul(bigTwo, d.modMul(pt.y, pt.z))
	return jacPoint{x: x3, y: y3, z: z3}
}

func (d *ecDomain) add(p1, p2 jacPoint) jacPoint {
	if p1.z.Sign() == 0 {
		return p2
	}
	if p2.z.Sign() == 0 {
		return p1
	}
	z1z1 := d.modSq(p1.z)
	z2z2 := d.modSq(p2.z)
	u1 := d.modMul(p1.x, z2z2)
	u2 := d.modMul(p2.x, z1z1)
	s1 := d.modMul(p1.y, d.modMul(p2.z, z2z2))
	s2 := d.modMul(p2.y, d.modMul(p1.z, z1z1))

	if u1.Cmp(u2) == 0 {
		if s1.Cmp(s2) == 0 {
			return d.double(p1)
		}
		return d.infinity()
	}

	h := d.modSub(u2, u1)
	r := d.modSub(s2, s1)
	hh := d.modSq(h)
	hhh := d.modMul(h, hh)
	v := d.modMul(u1, hh)

	x3 := d.modSub(d.modSub(d.modSq(r), hhh), d.modAdd(v, v))
	y3 := d.modSub(d.modMul(r, d.modSub(v, x3)), d.modMul(s1, hhh))
	z3 := d.modMul(d.modMul(p1.z, p2.z), h)
	return jacPoint{x: x3, y: y3, z: z3}
}

func (d *ecDomain) scalarMul(k *big.Int, pt jacPoint) jacPoint {
	res := d.infinity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		res = d.double(res)
		if k.Bit(i) == 1 {
			res = d.add(res, pt)
		}
	}
	return res
}

func (d *ecDomain) toAffine(pt jacPoint) (*big.Int, *big.Int, bool) {
	if pt.z.Sign() == 0 {
		return nil, nil, false
	}
	zInv := new(big.Int).ModInverse(pt.z, d.p)
	if zInv == nil {
		return nil, nil, false
	}
	zInv2 := d.modSq(zInv)
	zInv3 := d.modMul(zInv2, zInv)
	return d.modMul(pt.x, zInv2), d.modMul(pt.y, zInv3), true
}

func (d *ecDomain) isOnCurveXY(x, y *big.Int) bool {
	if x.Sign() < 0 || x.Cmp(d.p) >= 0 || y.Sign() < 0 || y.Cmp(d.p) >= 0 {
		return false
	}
	lhs := d.modSq(y)
	x3 := d.modMul(d.modSq(x), x)
	rhs := d.modAdd(d.modAdd(x3, d.modMul(d.a, x)), d.b)
	return lhs.Cmp(rhs) == 0
}

func (d *ecDomain) decompressYVal(x *big.Int, yOdd bool) (*big.Int, error) {
	if x.Sign() < 0 || x.Cmp(d.p) >= 0 {
		return nil, newError("EC x coordinate is out of field range!")
	}
	x3 := d.modMul(d.modSq(x), x)
	rhs := d.modAdd(d.modAdd(x3, d.modMul(d.a, x)), d.b)
	y := new(big.Int).ModSqrt(rhs, d.p)
	if y == nil {
		return nil, newError("EC x coordinate does not correspond to a point on the curve!")
	}
	isOdd := y.Bit(0) == 1
	if isOdd != yOdd {
		if y.Sign() == 0 {
			return nil, newError("EC compressed point has invalid parity for y = 0!")
		}
		y.Sub(d.p, y)
	}
	return y, nil
}

func (d *ecDomain) parsePublicPoint(raw []byte) (*big.Int, *big.Int, error) {
	if len(raw) == 0 {
		return nil, nil, newError("Empty elliptic curve public key!")
	}
	switch raw[0] {
	case 0x04:
		if len(raw) != 1+2*d.fieldSize {
			return nil, nil, newErrorf("Invalid uncompressed EC point length: expected %d, got %d!", 1+2*d.fieldSize, len(raw))
		}
		x := new(big.Int).SetBytes(raw[1 : 1+d.fieldSize])
		y := new(big.Int).SetBytes(raw[1+d.fieldSize:])
		if !d.isOnCurveXY(x, y) {
			return nil, nil, newError("EC public key point is not on curve!")
		}
		return x, y, nil
	case 0x02, 0x03:
		if len(raw) != 1+d.fieldSize {
			return nil, nil, newErrorf("Invalid compressed EC point length: expected %d, got %d!", 1+d.fieldSize, len(raw))
		}
		x := new(big.Int).SetBytes(raw[1:])
		y, err := d.decompressYVal(x, raw[0] == 0x03)
		if err != nil {
			return nil, nil, err
		}
		return x, y, nil
	default:
		return nil, nil, newErrorf("Unsupported EC point prefix 0x%02x!", raw[0])
	}
}

func bigToFixedBytes(v *big.Int, width int) []byte {
	out := make([]byte, width)
	v.FillBytes(out)
	return out
}

func ec2IsOnCurve(curve Curve, xBytes, yBytes []byte) (bool, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return false, err
	}
	if len(xBytes) != d.fieldSize || len(yBytes) != d.fieldSize {
		return false, nil
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	return d.isOnCurveXY(x, y), nil
}

func ec2DecompressY(curve Curve, xBytes []byte, yOdd bool) ([]byte, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return nil, err
	}
	if len(xBytes) != d.fieldSize {
		return nil, newErrorf("EC x coordinate for '%s' must be %d bytes, got %d!", curve.Name(), d.fieldSize, len(xBytes))
	}
	x := new(big.Int).SetBytes(xBytes)
	y, err := d.decompressYVal(x, yOdd)
	if err != nil {
		return nil, err
	}
	return bigToFixedBytes(y, d.fieldSize), nil
}

func ec2PublicPointFor(curve Curve, dBytes []byte) ([]byte, []byte, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return nil, nil, err
	}
	if len(dBytes) != d.orderSize {
		return nil, nil, newErrorf("EC private key for '%s' must be %d bytes, got %d!", curve.Name(), d.orderSize, len(dBytes))
	}
	scalar := new(big.Int).SetBytes(dBytes)
	if scalar.Sign() <= 0 || scalar.Cmp(d.n) >= 0 {
		return nil, nil, newErrorf("EC private scalar for '%s' is out of range [1, n-1]!", curve.Name())
	}
	x, y, ok := d.toAffine(d.scalarMul(scalar, d.generator()))
	if !ok {
		return nil, nil, newError("EC scalar multiplication produced point at infinity!")
	}
	return bigToFixedBytes(x, d.fieldSize), bigToFixedBytes(y, d.fieldSize), nil
}

func ec2ECDHSecret(curve Curve, privBytes, pubBytes []byte) ([]byte, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return nil, err
	}
	if len(privBytes) != d.orderSize {
		return nil, newErrorf("ECDH private key for '%s' must be %d bytes, got %d!", curve.Name(), d.orderSize, len(privBytes))
	}
	scalar := new(big.Int).SetBytes(privBytes)
	if scalar.Sign() <= 0 || scalar.Cmp(d.n) >= 0 {
		return nil, newErrorf("ECDH private scalar for '%s' is out of range [1, n-1]!", curve.Name())
	}
	px, py, err := d.parsePublicPoint(pubBytes)
	if err != nil {
		return nil, err
	}
	pt := jacPoint{x: px, y: py, z: big.NewInt(1)}
	sx, _, ok := d.toAffine(d.scalarMul(scalar, pt))
	if !ok {
		return nil, newError("ECDH produced point at infinity!")
	}
	return bigToFixedBytes(sx, d.fieldSize), nil
}

// bits2int (RFC 6979 §2.3.2): truncate leftmost qlen bits of input.
func bits2int(in []byte, qlen int) *big.Int {
	v := new(big.Int).SetBytes(in)
	blen := len(in) * 8
	if blen > qlen {
		v.Rsh(v, uint(blen-qlen))
	}
	return v
}

// bits2octets (RFC 6979 §2.3.4).
func bits2octets(in []byte, q *big.Int, qlen, rlen int) []byte {
	z1 := bits2int(in, qlen)
	z2 := new(big.Int).Mod(z1, q)
	return bigToFixedBytes(z2, rlen)
}

func digestForHashLen(n int) DigestAlgorithm {
	switch n {
	case 32:
		return DigestSHA256
	case 48:
		return DigestSHA384
	case 64:
		return DigestSHA512
	default:
		return DigestSHA256
	}
}

// ecdsaSign produces a deterministic RFC 6979 ECDSA signature encoded as raw r || s
// (preserving un-normalized s to match RFC 9053 / RFC 6979 test vectors).
func ecdsaSign(curve Curve, msgHash, privBytes []byte) ([]byte, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return nil, err
	}
	if len(privBytes) != d.orderSize {
		return nil, newErrorf("ECDSA private key for '%s' must be %d bytes, got %d!", curve.Name(), d.orderSize, len(privBytes))
	}
	x := new(big.Int).SetBytes(privBytes)
	if x.Sign() <= 0 || x.Cmp(d.n) >= 0 {
		return nil, newErrorf("ECDSA private key for '%s' is out of range [1, n-1]!", curve.Name())
	}

	qlen := d.n.BitLen()
	rlen := (qlen + 7) / 8
	hAlg := digestForHashLen(len(msgHash))
	hLen := hAlg.OutputLen()

	h1Int := bits2int(msgHash, qlen)
	bx := bigToFixedBytes(x, rlen)
	bh := bits2octets(msgHash, d.n, qlen, rlen)

	v := bytes.Repeat([]byte{0x01}, hLen)
	k := make([]byte, hLen)

	// Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1))
	buf := make([]byte, 0, len(v)+1+len(bx)+len(bh))
	buf = append(buf, v...)
	buf = append(buf, 0x00)
	buf = append(buf, bx...)
	buf = append(buf, bh...)
	k = hmacRaw(hAlg, k, buf)
	v = hmacRaw(hAlg, k, v)

	// Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1))
	buf[len(v)] = 0x01
	copy(buf[:len(v)], v)
	k = hmacRaw(hAlg, k, buf)
	v = hmacRaw(hAlg, k, v)

	gen := d.generator()
	for {
		var t []byte
		for len(t) < rlen {
			v = hmacRaw(hAlg, k, v)
			t = append(t, v...)
		}
		kCand := bits2int(t, qlen)
		if kCand.Sign() > 0 && kCand.Cmp(d.n) < 0 {
			rx, _, ok := d.toAffine(d.scalarMul(kCand, gen))
			if ok {
				r := new(big.Int).Mod(rx, d.n)
				if r.Sign() > 0 {
					kInv := new(big.Int).ModInverse(kCand, d.n)
					if kInv != nil {
						// s = k^-1 * (h1 + r * x) mod n
						s := new(big.Int).Mul(r, x)
						s.Add(s, h1Int)
						s.Mod(s, d.n)
						s.Mul(s, kInv)
						s.Mod(s, d.n)
						if s.Sign() > 0 {
							out := make([]byte, 2*d.orderSize)
							r.FillBytes(out[:d.orderSize])
							s.FillBytes(out[d.orderSize:])
							return out, nil
						}
					}
				}
			}
		}
		retry := make([]byte, len(v)+1)
		copy(retry, v)
		retry[len(v)] = 0x00
		k = hmacRaw(hAlg, k, retry)
		v = hmacRaw(hAlg, k, v)
	}
}

// ecdsaVerify verifies a raw r || s ECDSA signature over msgHash.
func ecdsaVerify(curve Curve, sig, msgHash, pubBytes []byte) (bool, error) {
	d, err := getECDomain(curve)
	if err != nil {
		return false, err
	}
	if len(sig) != 2*d.orderSize {
		return false, newErrorf("An ECDSA signature on '%s' must be %d bytes wide, but was %d bytes wide!",
			curve.Name(), 2*d.orderSize, len(sig))
	}
	r := new(big.Int).SetBytes(sig[:d.orderSize])
	s := new(big.Int).SetBytes(sig[d.orderSize:])
	if r.Sign() <= 0 || r.Cmp(d.n) >= 0 || s.Sign() <= 0 || s.Cmp(d.n) >= 0 {
		return false, nil
	}
	px, py, err := d.parsePublicPoint(pubBytes)
	if err != nil {
		return false, nil
	}
	sInv := new(big.Int).ModInverse(s, d.n)
	if sInv == nil {
		return false, nil
	}
	z := bits2int(msgHash, d.n.BitLen())
	u1 := new(big.Int).Mul(z, sInv)
	u1.Mod(u1, d.n)
	u2 := new(big.Int).Mul(r, sInv)
	u2.Mod(u2, d.n)

	p1 := d.scalarMul(u1, d.generator())
	p2 := d.scalarMul(u2, jacPoint{x: px, y: py, z: big.NewInt(1)})
	rx, _, ok := d.toAffine(d.add(p1, p2))
	if !ok {
		return false, nil
	}
	v := new(big.Int).Mod(rx, d.n)
	return v.Cmp(r) == 0, nil
}
