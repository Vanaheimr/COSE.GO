// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"
	"strings"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// KeyParts holds optional metadata shared by Key constructors.
type KeyParts struct {
	KeyIdentifier []byte
	Algorithm     *Algorithm
	KeyOperations []int64
}

// Key represents a COSE_Key (RFC 9052 §7, RFC 8230, RFC 9053, RFC 9964, RFC 10073).
//
// String and GoString redact all private/secret fields (`D`, `Priv`, `K`, `P`,
// `Q`, `DP`, `DQ`, `QInv`, `Other`, and unknown additional parameter values).
type Key struct {
	KeyType       int64
	KeyIdentifier []byte
	Algorithm     *Algorithm
	KeyOperations *mcbor.Value
	Curve         *Curve
	CurveID       *int64
	X             []byte
	Y             []byte
	D             []byte
	Pub           []byte
	Priv          []byte
	K             []byte
	N             []byte
	E             []byte
	P             []byte
	Q             []byte
	DP            []byte
	DQ            []byte
	QInv          []byte
	Other         *mcbor.Value
	Additional    []HeaderParam
}

// String formats the key safely with all secret parameters redacted.
func (k *Key) String() string {
	if k == nil {
		return "<nil>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Key{KeyType:%d", k.KeyType)
	if k.KeyIdentifier != nil {
		fmt.Fprintf(&b, ", KeyIdentifier:%x", k.KeyIdentifier)
	}
	if k.Algorithm != nil {
		fmt.Fprintf(&b, ", Algorithm:%s", k.Algorithm.Name())
	}
	if k.CurveID != nil {
		fmt.Fprintf(&b, ", CurveID:%d", *k.CurveID)
	}
	if k.X != nil {
		fmt.Fprintf(&b, ", X:<%d bytes>", len(k.X))
	}
	if k.Y != nil {
		fmt.Fprintf(&b, ", Y:<%d bytes>", len(k.Y))
	}
	if k.D != nil {
		b.WriteString(", D:<redacted>")
	}
	if k.Pub != nil {
		fmt.Fprintf(&b, ", Pub:<%d bytes>", len(k.Pub))
	}
	if k.Priv != nil {
		b.WriteString(", Priv:<redacted>")
	}
	if k.K != nil {
		b.WriteString(", K:<redacted>")
	}
	if k.N != nil {
		fmt.Fprintf(&b, ", N:<%d bytes>", len(k.N))
	}
	if k.E != nil {
		fmt.Fprintf(&b, ", E:%x", k.E)
	}
	if k.P != nil {
		b.WriteString(", P:<redacted>")
	}
	if k.Q != nil {
		b.WriteString(", Q:<redacted>")
	}
	if k.DP != nil {
		b.WriteString(", DP:<redacted>")
	}
	if k.DQ != nil {
		b.WriteString(", DQ:<redacted>")
	}
	if k.QInv != nil {
		b.WriteString(", QInv:<redacted>")
	}
	if k.Other != nil {
		b.WriteString(", Other:<redacted>")
	}
	if len(k.Additional) > 0 {
		fmt.Fprintf(&b, ", Additional:<%d redacted>", len(k.Additional))
	}
	b.WriteByte('}')
	return b.String()
}

// GoString formats the key safely for %#v with all secret parameters redacted.
func (k *Key) GoString() string {
	return "cose." + k.String()
}

func newEmptyKey(kty int64, parts KeyParts) *Key {
	var ops *mcbor.Value
	if parts.KeyOperations != nil {
		items := make([]mcbor.Value, len(parts.KeyOperations))
		for i, op := range parts.KeyOperations {
			items[i] = mcbor.Int64Value(op)
		}
		v := mcbor.ArrayValue(items)
		ops = &v
	}
	var algCopy *Algorithm
	if parts.Algorithm != nil {
		a := *parts.Algorithm
		algCopy = &a
	}
	return &Key{
		KeyType:       kty,
		KeyIdentifier: bytes.Clone(parts.KeyIdentifier),
		Algorithm:     algCopy,
		KeyOperations: ops,
	}
}

func paddedCoord(val []byte, width int, what string) ([]byte, error) {
	if len(val) == width {
		return bytes.Clone(val), nil
	}
	if len(val) > width {
		excess := len(val) - width
		for i := 0; i < excess; i++ {
			if val[i] != 0 {
				return nil, newErrorf("The %s of a COSE key must be %d bytes wide, but a %d-byte value does not fit!", what, width, len(val))
			}
		}
		return bytes.Clone(val[excess:]), nil
	}
	out := make([]byte, width)
	copy(out[width-len(val):], val)
	return out, nil
}

func minimalRSAInt(val []byte, what string) ([]byte, error) {
	first := -1
	for i, b := range val {
		if b != 0 {
			first = i
			break
		}
	}
	if first < 0 {
		return nil, newErrorf("The %s of an RSA key must not be zero!", what)
	}
	return bytes.Clone(val[first:]), nil
}

func parseRSAInt(v mcbor.Value, what string) ([]byte, error) {
	b, ok := cborAsBytes(v)
	if !ok {
		return nil, newErrorf("The %s of an RSA key must be a byte string!", what)
	}
	if len(b) == 0 || b[0] == 0x00 {
		return nil, newErrorf("The %s of an RSA key must be encoded in the minimum number of octets without leading zeroes [RFC 8230, Section 4]!", what)
	}
	return bytes.Clone(b), nil
}

func otherPrimesToCBOR(other []RSAOtherPrime) (*mcbor.Value, error) {
	if len(other) == 0 {
		return nil, nil
	}
	arr := make([]mcbor.Value, len(other))
	for i, p := range other {
		r, err := minimalRSAInt(p.R, fmt.Sprintf("factor r_i of prime %d", i+3))
		if err != nil {
			return nil, err
		}
		d, err := minimalRSAInt(p.D, fmt.Sprintf("exponent d_i of prime %d", i+3))
		if err != nil {
			return nil, err
		}
		t, err := minimalRSAInt(p.T, fmt.Sprintf("coefficient t_i of prime %d", i+3))
		if err != nil {
			return nil, err
		}
		arr[i] = mcbor.MapValue([]mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelRI), Value: mcbor.BytesValue(r)},
			{Key: mcbor.Int64Value(KeyLabelDI), Value: mcbor.BytesValue(d)},
			{Key: mcbor.Int64Value(KeyLabelTI), Value: mcbor.BytesValue(t)},
		})
	}
	v := mcbor.ArrayValue(arr)
	return &v, nil
}

func parseOtherPrimes(v mcbor.Value) ([]RSAOtherPrime, error) {
	if v.Kind != mcbor.KindArray {
		return nil, newError("The further primes of a multi-prime RSA key must be an array of maps [RFC 8230, Section 4]!")
	}
	if len(v.ArrayVal) == 0 {
		return nil, newError("The further primes of a multi-prime RSA key must name at least one prime, or the field must be absent [RFC 8230, Section 4]!")
	}
	out := make([]RSAOtherPrime, len(v.ArrayVal))
	for i, item := range v.ArrayVal {
		if item.Kind != mcbor.KindMap {
			return nil, newErrorf("Multi-prime RSA entry for prime %d must be a CBOR map!", i+3)
		}
		var r, d, t []byte
		for _, e := range item.MapVal {
			if id, ok := cborAsInt64(e.Key); ok {
				var err error
				switch id {
				case KeyLabelRI:
					r, err = parseRSAInt(e.Value, "prime factor r_i")
				case KeyLabelDI:
					d, err = parseRSAInt(e.Value, "CRT exponent d_i")
				case KeyLabelTI:
					t, err = parseRSAInt(e.Value, "CRT coefficient t_i")
				}
				if err != nil {
					return nil, err
				}
			}
		}
		if r == nil || d == nil || t == nil {
			return nil, newError("Multi-prime RSA entry requires r_i, d_i, and t_i!")
		}
		out[i] = RSAOtherPrime{R: r, D: d, T: t}
	}
	return out, nil
}

// NewEC2PrivateKey constructs an EC2 (or OKP if given an OKP curve) key pair from a private scalar/seed.
func NewEC2PrivateKey(curve Curve, d []byte, parts KeyParts) (*Key, error) {
	if curve.KeyType() == KeyTypeOKP {
		return NewOKPPrivateKey(curve, d, parts)
	}
	scalar, err := paddedCoord(d, curve.OrderSize(), "private key")
	if err != nil {
		return nil, err
	}
	x, y, err := ec2PublicPointFor(curve, scalar)
	if err != nil {
		return nil, err
	}
	k := newEmptyKey(KeyTypeEC2, parts)
	c := curve
	id := curve.ID()
	k.Curve = &c
	k.CurveID = &id
	k.X = x
	k.Y = y
	k.D = scalar
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewEC2PublicKey constructs an EC2 public key from (x, y) coordinates.
func NewEC2PublicKey(curve Curve, x, y []byte, parts KeyParts) (*Key, error) {
	if !curve.IsEC2() {
		return nil, newErrorf("Curve '%s' is not an EC2 curve!", curve.Name())
	}
	xp, err := paddedCoord(x, curve.FieldSize(), "x coordinate")
	if err != nil {
		return nil, err
	}
	yp, err := paddedCoord(y, curve.FieldSize(), "y coordinate")
	if err != nil {
		return nil, err
	}
	onCurve, err := ec2IsOnCurve(curve, xp, yp)
	if err != nil {
		return nil, err
	}
	if !onCurve {
		return nil, newErrorf("EC2 public key point is not on curve '%s'!", curve.Name())
	}
	k := newEmptyKey(KeyTypeEC2, parts)
	c := curve
	id := curve.ID()
	k.Curve = &c
	k.CurveID = &id
	k.X = xp
	k.Y = yp
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewEC2CompressedPublicKey constructs an EC2 public key from x and the y parity bit.
func NewEC2CompressedPublicKey(curve Curve, x []byte, yOdd bool, parts KeyParts) (*Key, error) {
	if !curve.IsEC2() {
		return nil, newErrorf("Curve '%s' is not an EC2 curve!", curve.Name())
	}
	xp, err := paddedCoord(x, curve.FieldSize(), "x coordinate")
	if err != nil {
		return nil, err
	}
	yp, err := ec2DecompressY(curve, xp, yOdd)
	if err != nil {
		return nil, err
	}
	return NewEC2PublicKey(curve, xp, yp, parts)
}

// NewOKPPrivateKey constructs an OKP (Ed25519, Ed448, X25519, X448) key pair from its private key bytes.
func NewOKPPrivateKey(curve Curve, d []byte, parts KeyParts) (*Key, error) {
	if curve.KeyType() != KeyTypeOKP {
		return nil, newErrorf("Curve '%s' is not an OKP curve!", curve.Name())
	}
	var pub []byte
	var err error
	if curve.IsEdDSA() {
		pub, err = eddsaPublicKeyFor(curve, d)
	} else {
		pub, err = montgomeryPublicKeyFor(curve, d)
	}
	if err != nil {
		return nil, err
	}
	k := newEmptyKey(KeyTypeOKP, parts)
	c := curve
	id := curve.ID()
	k.Curve = &c
	k.CurveID = &id
	k.X = pub
	k.D = bytes.Clone(d)
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewOKPPublicKey constructs an OKP public key.
func NewOKPPublicKey(curve Curve, x []byte, parts KeyParts) (*Key, error) {
	if curve.KeyType() != KeyTypeOKP {
		return nil, newErrorf("Curve '%s' is not an OKP curve!", curve.Name())
	}
	if len(x) != curve.FieldSize() {
		return nil, newErrorf("OKP public key for '%s' must be %d bytes, got %d!", curve.Name(), curve.FieldSize(), len(x))
	}
	k := newEmptyKey(KeyTypeOKP, parts)
	c := curve
	id := curve.ID()
	k.Curve = &c
	k.CurveID = &id
	k.X = bytes.Clone(x)
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewSymmetricKey constructs a Symmetric COSE key (kty=4).
func NewSymmetricKey(kBytes []byte, parts KeyParts) (*Key, error) {
	if len(kBytes) == 0 {
		return nil, newError("Symmetric key material must not be empty!")
	}
	k := newEmptyKey(KeyTypeSymmetric, parts)
	k.K = bytes.Clone(kBytes)
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewAKPPrivateKey constructs an AKP key pair (ML-DSA-44/65/87 or ML-DSA-44-Ed25519) from its private seed/bytes.
func NewAKPPrivateKey(alg Algorithm, priv []byte, parts KeyParts) (*Key, error) {
	pubSize, privSize, ok := alg.AKPSizes()
	if !ok {
		return nil, newErrorf("The COSE algorithm '%s' is not an AKP algorithm!", alg.Name())
	}
	if len(priv) != privSize {
		return nil, newErrorf("AKP private key for '%s' must be %d bytes, got %d!", alg.Name(), privSize, len(priv))
	}
	var pub []byte
	var err error
	if alg.Family() == FamilyMLDSA {
		pub, err = mldsaPublicKeyFor(alg, priv)
	} else {
		pub, err = compositePublicKeyFor(alg, priv)
	}
	if err != nil {
		return nil, err
	}
	if len(pub) != pubSize {
		return nil, newErrorf("Unexpected AKP public key length for '%s'!", alg.Name())
	}
	a := alg
	parts.Algorithm = &a
	k := newEmptyKey(KeyTypeAKP, parts)
	k.Pub = pub
	k.Priv = bytes.Clone(priv)
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewAKPPublicKey constructs an AKP public key (ML-DSA-44/65/87 or ML-DSA-44-Ed25519).
func NewAKPPublicKey(alg Algorithm, pub []byte, parts KeyParts) (*Key, error) {
	pubSize, _, ok := alg.AKPSizes()
	if !ok {
		return nil, newErrorf("The COSE algorithm '%s' is not an AKP algorithm!", alg.Name())
	}
	if len(pub) != pubSize {
		return nil, newErrorf("AKP public key for '%s' must be %d bytes, got %d!", alg.Name(), pubSize, len(pub))
	}
	a := alg
	parts.Algorithm = &a
	k := newEmptyKey(KeyTypeAKP, parts)
	k.Pub = bytes.Clone(pub)
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewRSAPublicKey constructs an RSA public key (kty=3, RFC 8230).
func NewRSAPublicKey(n, e []byte, parts KeyParts) (*Key, error) {
	nm, err := minimalRSAInt(n, "modulus n")
	if err != nil {
		return nil, err
	}
	em, err := minimalRSAInt(e, "public exponent e")
	if err != nil {
		return nil, err
	}
	if _, _, _, err := rsaModulusOf(nm); err != nil {
		return nil, err
	}
	k := newEmptyKey(KeyTypeRSA, parts)
	k.N = nm
	k.E = em
	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewRSAPrivateKey constructs an RSA private key (2-prime or multi-prime CRT, RFC 8230).
func NewRSAPrivateKey(n, e, d, p, q, dp, dq, qInv []byte, other []RSAOtherPrime, parts KeyParts) (*Key, error) {
	k, err := NewRSAPublicKey(n, e, parts)
	if err != nil {
		return nil, err
	}
	if k.D, err = minimalRSAInt(d, "private exponent d"); err != nil {
		return nil, err
	}
	if k.P, err = minimalRSAInt(p, "prime factor p"); err != nil {
		return nil, err
	}
	if k.Q, err = minimalRSAInt(q, "prime factor q"); err != nil {
		return nil, err
	}
	if k.DP, err = minimalRSAInt(dp, "CRT exponent dP"); err != nil {
		return nil, err
	}
	if k.DQ, err = minimalRSAInt(dq, "CRT exponent dQ"); err != nil {
		return nil, err
	}
	if k.QInv, err = minimalRSAInt(qInv, "CRT coefficient qInv"); err != nil {
		return nil, err
	}
	if k.Other, err = otherPrimesToCBOR(other); err != nil {
		return nil, err
	}
	return k, nil
}

// PublicKey returns a copy of this key with all private parameters removed.
func (k *Key) PublicKey() (*Key, error) {
	if k.KeyType == KeyTypeSymmetric {
		return nil, newError("A Symmetric COSE key has no public portion!")
	}
	out := &Key{
		KeyType:       k.KeyType,
		KeyIdentifier: bytes.Clone(k.KeyIdentifier),
		X:             bytes.Clone(k.X),
		Y:             bytes.Clone(k.Y),
		Pub:           bytes.Clone(k.Pub),
		N:             bytes.Clone(k.N),
		E:             bytes.Clone(k.E),
	}
	if k.Algorithm != nil {
		a := *k.Algorithm
		out.Algorithm = &a
	}
	if k.Curve != nil {
		c := *k.Curve
		out.Curve = &c
	}
	if k.CurveID != nil {
		id := *k.CurveID
		out.CurveID = &id
	}
	return out, nil
}

// ParseKeyBytes parses a CBOR-encoded COSE_Key.
func ParseKeyBytes(input []byte, limits ...ParseLimits) (*Key, error) {
	v, err := decodeLenient(input, resolveLimits(limits...))
	if err != nil {
		return nil, err
	}
	return ParseKeyCBOR(v)
}

// ParseKeyCBOR parses a CBOR map as a COSE_Key.
func ParseKeyCBOR(v mcbor.Value) (*Key, error) {
	if v.Kind != mcbor.KindMap {
		return nil, newErrorf("A COSE key must be a CBOR map, got %s!", cborTypeName(v))
	}
	// Check for duplicate map labels.
	for i := range v.MapVal {
		for j := 0; j < i; j++ {
			if SameLabel(v.MapVal[j].Key, v.MapVal[i].Key) {
				return nil, newError("A COSE key contains duplicate parameter labels!")
			}
		}
	}

	var kty *int64
	for _, e := range v.MapVal {
		if id, ok := cborAsInt64(e.Key); ok && id == KeyLabelKeyType {
			val, ok := cborAsInt64(e.Value)
			if !ok {
				return nil, newError("COSE key kty (1) must be an integer!")
			}
			kty = &val
		}
	}
	if kty == nil {
		return nil, newError("COSE key is missing required parameter kty (1)!")
	}

	k := &Key{KeyType: *kty}
	var yBool *bool
	var rawX, rawY, rawD []byte

	for _, e := range v.MapVal {
		id, isInt := cborAsInt64(e.Key)
		if !isInt {
			k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
			continue
		}
		switch id {
		case KeyLabelKeyType:
			// already handled
		case KeyLabelKeyIdentifier:
			b, ok := cborAsBytes(e.Value)
			if !ok {
				return nil, newError("COSE key kid (2) must be a byte string!")
			}
			k.KeyIdentifier = bytes.Clone(b)
		case KeyLabelAlgorithm:
			alg, err := AlgorithmFromCBOR(e.Value)
			if err != nil {
				return nil, err
			}
			k.Algorithm = &alg
		case KeyLabelKeyOperations:
			val := e.Value
			k.KeyOperations = &val
		default:
			switch *kty {
			case KeyTypeEC2, KeyTypeOKP:
				switch id {
				case KeyLabelCurve:
					cid, ok := cborAsInt64(e.Value)
					if !ok {
						return nil, newError("COSE key crv (-1) must be an integer!")
					}
					k.CurveID = &cid
					if c, ok := CurveFromID(cid); ok {
						k.Curve = &c
					}
				case KeyLabelX:
					b, ok := cborAsBytes(e.Value)
					if !ok {
						return nil, newError("COSE key x (-2) must be a byte string!")
					}
					rawX = bytes.Clone(b)
				case KeyLabelY:
					if *kty == KeyTypeOKP {
						return nil, newError("An OKP COSE key must not carry a y (-3) coordinate!")
					}
					switch e.Value.Kind {
					case mcbor.KindBytes:
						rawY = bytes.Clone(e.Value.BytesVal)
					case mcbor.KindBool:
						b := e.Value.BoolVal
						yBool = &b
					default:
						return nil, newError("EC2 COSE key y (-3) must be a byte string or boolean!")
					}
				case KeyLabelD:
					b, ok := cborAsBytes(e.Value)
					if !ok {
						return nil, newError("COSE key d (-4) must be a byte string!")
					}
					rawD = bytes.Clone(b)
				default:
					k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
				}
			case KeyTypeSymmetric:
				if id == KeyLabelK {
					b, ok := cborAsBytes(e.Value)
					if !ok {
						return nil, newError("Symmetric COSE key k (-1) must be a byte string!")
					}
					k.K = bytes.Clone(b)
				} else {
					k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
				}
			case KeyTypeAKP:
				switch id {
				case KeyLabelPub:
					b, ok := cborAsBytes(e.Value)
					if !ok {
						return nil, newError("AKP COSE key pub (-1) must be a byte string!")
					}
					k.Pub = bytes.Clone(b)
				case KeyLabelPriv:
					b, ok := cborAsBytes(e.Value)
					if !ok {
						return nil, newError("AKP COSE key priv (-2) must be a byte string!")
					}
					k.Priv = bytes.Clone(b)
				default:
					k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
				}
			case KeyTypeRSA:
				var err error
				switch id {
				case KeyLabelN:
					k.N, err = parseRSAInt(e.Value, "modulus n")
				case KeyLabelE:
					k.E, err = parseRSAInt(e.Value, "public exponent e")
				case KeyLabelRSAD:
					k.D, err = parseRSAInt(e.Value, "private exponent d")
				case KeyLabelP:
					k.P, err = parseRSAInt(e.Value, "prime factor p")
				case KeyLabelQ:
					k.Q, err = parseRSAInt(e.Value, "prime factor q")
				case KeyLabelDP:
					k.DP, err = parseRSAInt(e.Value, "CRT exponent dP")
				case KeyLabelDQ:
					k.DQ, err = parseRSAInt(e.Value, "CRT exponent dQ")
				case KeyLabelQInv:
					k.QInv, err = parseRSAInt(e.Value, "CRT coefficient qInv")
				case KeyLabelOther:
					if _, err = parseOtherPrimes(e.Value); err == nil {
						val := e.Value
						k.Other = &val
					}
				default:
					k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
				}
				if err != nil {
					return nil, err
				}
			default:
				k.Additional = append(k.Additional, HeaderParam{Label: e.Key, Value: e.Value})
			}
		}
	}

	// Post-parse key type specific validation and decompression.
	switch k.KeyType {
	case KeyTypeEC2:
		if k.Curve == nil {
			return nil, newError("EC2 COSE key is missing a recognized curve (crv -1)!")
		}
		if !k.Curve.IsEC2() {
			return nil, newErrorf("Curve '%s' cannot be used with key type EC2!", k.Curve.Name())
		}
		if rawD != nil {
			dPad, err := paddedCoord(rawD, k.Curve.OrderSize(), "private key")
			if err != nil {
				return nil, err
			}
			k.D = dPad
		}
		if rawX != nil {
			xPad, err := paddedCoord(rawX, k.Curve.FieldSize(), "x coordinate")
			if err != nil {
				return nil, err
			}
			k.X = xPad
			if rawY != nil {
				yPad, err := paddedCoord(rawY, k.Curve.FieldSize(), "y coordinate")
				if err != nil {
					return nil, err
				}
				onCurve, err := ec2IsOnCurve(*k.Curve, xPad, yPad)
				if err != nil || !onCurve {
					return nil, newErrorf("EC2 public key point is not on curve '%s'!", k.Curve.Name())
				}
				k.Y = yPad
			} else if yBool != nil {
				yPad, err := ec2DecompressY(*k.Curve, xPad, *yBool)
				if err != nil {
					return nil, err
				}
				k.Y = yPad
			}
		} else if k.D != nil {
			x, y, err := ec2PublicPointFor(*k.Curve, k.D)
			if err != nil {
				return nil, err
			}
			k.X, k.Y = x, y
		}
		if k.X == nil && k.D == nil {
			return nil, newError("EC2 COSE key requires at least x/y or d!")
		}
	case KeyTypeOKP:
		if k.Curve == nil {
			return nil, newError("OKP COSE key is missing a recognized curve (crv -1)!")
		}
		if k.Curve.KeyType() != KeyTypeOKP {
			return nil, newErrorf("Curve '%s' cannot be used with key type OKP!", k.Curve.Name())
		}
		if rawD != nil {
			if len(rawD) != k.Curve.OrderSize() {
				return nil, newErrorf("OKP private key for '%s' must be %d bytes, got %d!", k.Curve.Name(), k.Curve.OrderSize(), len(rawD))
			}
			k.D = rawD
		}
		if rawX != nil {
			if len(rawX) != k.Curve.FieldSize() {
				return nil, newErrorf("OKP public key for '%s' must be %d bytes, got %d!", k.Curve.Name(), k.Curve.FieldSize(), len(rawX))
			}
			k.X = rawX
		} else if k.D != nil {
			var pub []byte
			var err error
			if k.Curve.IsEdDSA() {
				pub, err = eddsaPublicKeyFor(*k.Curve, k.D)
			} else {
				pub, err = montgomeryPublicKeyFor(*k.Curve, k.D)
			}
			if err != nil {
				return nil, err
			}
			k.X = pub
		}
		if k.X == nil && k.D == nil {
			return nil, newError("OKP COSE key requires at least x or d!")
		}
	case KeyTypeSymmetric:
		if len(k.K) == 0 {
			return nil, newError("Symmetric COSE key requires non-empty k (-1)!")
		}
	case KeyTypeAKP:
		if k.Algorithm == nil {
			return nil, newError("AKP COSE key requires alg (3)!")
		}
		pubSize, privSize, ok := k.Algorithm.AKPSizes()
		if !ok {
			return nil, newErrorf("Algorithm '%s' is not an AKP algorithm!", k.Algorithm.Name())
		}
		if k.Priv != nil && len(k.Priv) != privSize {
			return nil, newErrorf("AKP private key for '%s' must be %d bytes, got %d!", k.Algorithm.Name(), privSize, len(k.Priv))
		}
		if k.Pub != nil && len(k.Pub) != pubSize {
			return nil, newErrorf("AKP public key for '%s' must be %d bytes, got %d!", k.Algorithm.Name(), pubSize, len(k.Pub))
		}
		if k.Pub == nil && k.Priv != nil {
			var pub []byte
			var err error
			if k.Algorithm.Family() == FamilyMLDSA {
				pub, err = mldsaPublicKeyFor(*k.Algorithm, k.Priv)
			} else {
				pub, err = compositePublicKeyFor(*k.Algorithm, k.Priv)
			}
			if err != nil {
				return nil, err
			}
			k.Pub = pub
		}
		if k.Pub == nil && k.Priv == nil {
			return nil, newError("AKP COSE key requires pub (-1) or priv (-2)!")
		}
	case KeyTypeRSA:
		if k.N == nil || k.E == nil {
			return nil, newError("RSA COSE key requires modulus n (-1) and public exponent e (-2)!")
		}
		if _, _, _, err := rsaModulusOf(k.N); err != nil {
			return nil, err
		}
		hasAnyPriv := k.D != nil || k.P != nil || k.Q != nil || k.DP != nil || k.DQ != nil || k.QInv != nil || k.Other != nil
		if hasAnyPriv {
			if k.D == nil || k.P == nil || k.Q == nil || k.DP == nil || k.DQ == nil || k.QInv == nil {
				return nil, newError("An RSA private key must include all CRT parameters d, p, q, dP, dQ, and qInv [RFC 8230, Section 4]!")
			}
		}
	}

	if err := k.validateKeyOps(); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Key) hasAgreementCurve() bool {
	return k.Curve != nil && k.Curve.KeyType() == k.KeyType && k.Curve.IsECDH()
}

func (k *Key) validateKeyOps() error {
	if k.KeyOperations == nil {
		return nil
	}
	if k.KeyOperations.Kind != mcbor.KindArray {
		return newError("COSE key_ops must be an array of integer or text labels!")
	}
	for _, item := range k.KeyOperations.ArrayVal {
		if item.Kind != mcbor.KindInt && item.Kind != mcbor.KindText {
			return newError("COSE key_ops must be an array of integer or text labels!")
		}
	}
	if len(k.KeyOperations.ArrayVal) == 0 && (k.D != nil || !k.hasAgreementCurve()) {
		return newError("Only a public key for key agreement may have empty key_ops!")
	}
	return nil
}

func (k *Key) requireOperation(allowed ...int64) error {
	if k.KeyOperations == nil {
		return nil
	}
	if k.KeyOperations.Kind != mcbor.KindArray {
		return newError("COSE key_ops must be an array!")
	}
	for _, item := range k.KeyOperations.ArrayVal {
		if id, ok := cborAsInt64(item); ok {
			for _, a := range allowed {
				if id == a {
					return nil
				}
			}
		}
	}
	return newError("The COSE key's key_ops does not permit this operation!")
}

func (k *Key) requireAlgorithm(alg Algorithm) error {
	if k.Algorithm != nil && *k.Algorithm != alg {
		return newErrorf("The COSE key is restricted to algorithm '%s', but '%s' was requested!",
			k.Algorithm.Name(), alg.Name())
	}
	return nil
}

func (k *Key) validateFor(alg Algorithm, signing bool) error {
	if signing {
		if err := k.requireOperation(KeyOpSign); err != nil {
			return err
		}
	} else {
		if err := k.requireOperation(KeyOpVerify); err != nil {
			return err
		}
	}
	if !alg.IsSigning() {
		return newErrorf("'%s' is not a signature algorithm!", alg.Name())
	}
	if err := k.requireAlgorithm(alg); err != nil {
		return err
	}
	switch alg.Family() {
	case FamilyECDSA:
		if k.KeyType != KeyTypeEC2 {
			return newErrorf("Algorithm '%s' requires an EC2 key, got key type %d!", alg.Name(), k.KeyType)
		}
		if signing && len(k.D) == 0 {
			return newError("Signing requires a private EC2 key (d)!")
		}
		if !signing && (len(k.X) == 0 || len(k.Y) == 0) {
			return newError("Verification requires an EC2 public key (x, y)!")
		}
	case FamilyEdDSA:
		if k.KeyType != KeyTypeOKP {
			return newErrorf("Algorithm '%s' requires an OKP key, got key type %d!", alg.Name(), k.KeyType)
		}
		if signing && len(k.D) == 0 {
			return newError("Signing requires a private OKP key (d)!")
		}
		if !signing && len(k.X) == 0 {
			return newError("Verification requires an OKP public key (x)!")
		}
	case FamilyMLDSA, FamilyComposite:
		if k.KeyType != KeyTypeAKP {
			return newErrorf("Algorithm '%s' requires an AKP key, got key type %d!", alg.Name(), k.KeyType)
		}
		if signing && len(k.Priv) == 0 {
			return newError("Signing requires a private AKP key (priv)!")
		}
		if !signing && len(k.Pub) == 0 {
			return newError("Verification requires a public AKP key (pub)!")
		}
	case FamilyRSAPSS, FamilyRSAPKCS1:
		if k.KeyType != KeyTypeRSA {
			return newErrorf("Algorithm '%s' requires an RSA key, got key type %d!", alg.Name(), k.KeyType)
		}
		if signing && (k.D == nil || k.P == nil || k.Q == nil || k.DP == nil || k.DQ == nil || k.QInv == nil) {
			return newError("Signing requires an RSA private key with CRT parameters!")
		}
		if !signing && (k.N == nil || k.E == nil) {
			return newError("Verification requires an RSA public key (n, e)!")
		}
	}
	return nil
}

func (k *Key) ec2UncompressedPublic() ([]byte, error) {
	if k.KeyType != KeyTypeEC2 || k.Curve == nil || len(k.X) == 0 || len(k.Y) == 0 {
		return nil, newError("Missing EC2 public point!")
	}
	out := make([]byte, 1+len(k.X)+len(k.Y))
	out[0] = 0x04
	copy(out[1:], k.X)
	copy(out[1+len(k.X):], k.Y)
	return out, nil
}

// PublicKeyBytes returns the raw public key bytes (uncompressed EC2 point, OKP x, or AKP pub).
func (k *Key) PublicKeyBytes() ([]byte, error) {
	return k.publicKeyBytes()
}

// PrivateKeyBytes returns the raw private key bytes (EC2/OKP d, AKP priv, or Symmetric k).
func (k *Key) PrivateKeyBytes() ([]byte, error) {
	return k.privateKeyBytes()
}

func (k *Key) publicKeyBytes() ([]byte, error) {
	switch k.KeyType {
	case KeyTypeEC2:
		return k.ec2UncompressedPublic()
	case KeyTypeOKP:
		if len(k.X) == 0 {
			return nil, newError("Missing OKP public key (x)!")
		}
		return bytes.Clone(k.X), nil
	case KeyTypeAKP:
		if len(k.Pub) == 0 {
			return nil, newError("Missing AKP public key (pub)!")
		}
		return bytes.Clone(k.Pub), nil
	default:
		return nil, newErrorf("Key type %d does not expose raw public key bytes!", k.KeyType)
	}
}

func (k *Key) privateKeyBytes() ([]byte, error) {
	switch k.KeyType {
	case KeyTypeEC2, KeyTypeOKP:
		if len(k.D) == 0 {
			return nil, newError("Missing private key (d)!")
		}
		return bytes.Clone(k.D), nil
	case KeyTypeAKP:
		if len(k.Priv) == 0 {
			return nil, newError("Missing AKP private key (priv)!")
		}
		return bytes.Clone(k.Priv), nil
	case KeyTypeSymmetric:
		if len(k.K) == 0 {
			return nil, newError("Missing Symmetric key (k)!")
		}
		return bytes.Clone(k.K), nil
	default:
		return nil, newErrorf("Key type %d does not expose raw private key bytes!", k.KeyType)
	}
}

func (k *Key) toRSAPublicKey() (rsaPublicKey, error) {
	if k.KeyType != KeyTypeRSA || k.N == nil || k.E == nil {
		return rsaPublicKey{}, newError("Missing RSA public key (n, e)!")
	}
	return rsaPublicKey{n: k.N, e: k.E}, nil
}

func (k *Key) toRSAPrivateKey() (rsaPrivateKey, error) {
	if k.KeyType != KeyTypeRSA || k.N == nil || k.E == nil || k.D == nil || k.P == nil || k.Q == nil || k.DP == nil || k.DQ == nil || k.QInv == nil {
		return rsaPrivateKey{}, newError("Missing RSA private CRT key parameters!")
	}
	var other []RSAOtherPrime
	if k.Other != nil {
		var err error
		other, err = parseOtherPrimes(*k.Other)
		if err != nil {
			return rsaPrivateKey{}, err
		}
	}
	return rsaPrivateKey{
		n: k.N, e: k.E, d: k.D, p: k.P, q: k.Q, dp: k.DP, dq: k.DQ, qInv: k.QInv, other: other,
	}, nil
}

// ToCBOR converts the key to a CBOR map in canonical label order.
func (k *Key) ToCBOR() mcbor.Value {
	entries := []mcbor.MapEntry{
		{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
	}
	if k.KeyIdentifier != nil {
		entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelKeyIdentifier), Value: mcbor.BytesValue(k.KeyIdentifier)})
	}
	if k.Algorithm != nil {
		entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelAlgorithm), Value: k.Algorithm.ToCBOR()})
	}
	if k.KeyOperations != nil {
		entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelKeyOperations), Value: *k.KeyOperations})
	}
	switch k.KeyType {
	case KeyTypeAKP:
		if k.Pub != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelPub), Value: mcbor.BytesValue(k.Pub)})
		}
		if k.Priv != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelPriv), Value: mcbor.BytesValue(k.Priv)})
		}
	case KeyTypeSymmetric:
		if k.K != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelK), Value: mcbor.BytesValue(k.K)})
		}
	case KeyTypeRSA:
		if k.N != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelN), Value: mcbor.BytesValue(k.N)})
		}
		if k.E != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelE), Value: mcbor.BytesValue(k.E)})
		}
		if k.D != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelRSAD), Value: mcbor.BytesValue(k.D)})
		}
		if k.P != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelP), Value: mcbor.BytesValue(k.P)})
		}
		if k.Q != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelQ), Value: mcbor.BytesValue(k.Q)})
		}
		if k.DP != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelDP), Value: mcbor.BytesValue(k.DP)})
		}
		if k.DQ != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelDQ), Value: mcbor.BytesValue(k.DQ)})
		}
		if k.QInv != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelQInv), Value: mcbor.BytesValue(k.QInv)})
		}
		if k.Other != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelOther), Value: *k.Other})
		}
	default:
		if k.CurveID != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelCurve), Value: mcbor.Int64Value(*k.CurveID)})
		}
		if k.X != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelX), Value: mcbor.BytesValue(k.X)})
		}
		if k.Y != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelY), Value: mcbor.BytesValue(k.Y)})
		}
		if k.D != nil {
			entries = append(entries, mcbor.MapEntry{Key: mcbor.Int64Value(KeyLabelD), Value: mcbor.BytesValue(k.D)})
		}
	}
	for _, a := range k.Additional {
		entries = append(entries, mcbor.MapEntry{Key: a.Label, Value: a.Value})
	}
	return mcbor.MapValue(entries)
}

// ToBytes encodes the COSE_Key to CBOR bytes.
func (k *Key) ToBytes() ([]byte, error) {
	return encodePreserve(k.ToCBOR())
}

// ThumbprintInput returns the RFC 9679 §3 (and RFC 9964 for AKP) deterministic CBOR thumbprint input.
func (k *Key) ThumbprintInput() ([]byte, error) {
	var entries []mcbor.MapEntry
	switch k.KeyType {
	case KeyTypeEC2:
		if k.CurveID == nil || k.X == nil || k.Y == nil {
			return nil, newError("EC2 thumbprint requires curve, x, and y!")
		}
		entries = []mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
			{Key: mcbor.Int64Value(KeyLabelCurve), Value: mcbor.Int64Value(*k.CurveID)},
			{Key: mcbor.Int64Value(KeyLabelX), Value: mcbor.BytesValue(k.X)},
			{Key: mcbor.Int64Value(KeyLabelY), Value: mcbor.BytesValue(k.Y)},
		}
	case KeyTypeOKP:
		if k.CurveID == nil || k.X == nil {
			return nil, newError("OKP thumbprint requires curve and x!")
		}
		entries = []mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
			{Key: mcbor.Int64Value(KeyLabelCurve), Value: mcbor.Int64Value(*k.CurveID)},
			{Key: mcbor.Int64Value(KeyLabelX), Value: mcbor.BytesValue(k.X)},
		}
	case KeyTypeAKP:
		if k.Algorithm == nil || k.Pub == nil {
			return nil, newError("AKP thumbprint requires algorithm and pub!")
		}
		entries = []mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
			{Key: mcbor.Int64Value(KeyLabelAlgorithm), Value: k.Algorithm.ToCBOR()},
			{Key: mcbor.Int64Value(KeyLabelPub), Value: mcbor.BytesValue(k.Pub)},
		}
	case KeyTypeRSA:
		if k.N == nil || k.E == nil {
			return nil, newError("RSA thumbprint requires modulus n and public exponent e!")
		}
		entries = []mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
			{Key: mcbor.Int64Value(KeyLabelN), Value: mcbor.BytesValue(k.N)},
			{Key: mcbor.Int64Value(KeyLabelE), Value: mcbor.BytesValue(k.E)},
		}
	case KeyTypeSymmetric:
		if k.K == nil {
			return nil, newError("Symmetric thumbprint requires key value k!")
		}
		entries = []mcbor.MapEntry{
			{Key: mcbor.Int64Value(KeyLabelKeyType), Value: mcbor.Int64Value(k.KeyType)},
			{Key: mcbor.Int64Value(KeyLabelK), Value: mcbor.BytesValue(k.K)},
		}
	default:
		return nil, newErrorf("The thumbprint of a COSE key of key type %d is not implemented!", k.KeyType)
	}
	return EncodeDeterministic(mcbor.MapValue(entries))
}

// Thumbprint computes the RFC 9679 COSE Key Thumbprint (defaults to SHA-256 when hash == 0).
func (k *Key) Thumbprint(hash DigestAlgorithm) ([]byte, error) {
	if hash == 0 {
		hash = DigestSHA256
	}
	in, err := k.ThumbprintInput()
	if err != nil {
		return nil, err
	}
	return Digest(hash, in), nil
}

// ThumbprintKeyIdentifier returns the first length bytes of the RFC 9679 thumbprint.
func (k *Key) ThumbprintKeyIdentifier(length int, hash DigestAlgorithm) ([]byte, error) {
	full, err := k.Thumbprint(hash)
	if err != nil {
		return nil, err
	}
	if length <= 0 || length > len(full) {
		return nil, newErrorf("A thumbprint key identifier must be between 1 and %d bytes, got %d!", len(full), length)
	}
	return bytes.Clone(full[:length]), nil
}
