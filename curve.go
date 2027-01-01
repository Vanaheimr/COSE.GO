// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

// Registered COSE key types (RFC 9052 §7, RFC 8230 §4, RFC 9053 §7.3, RFC 9964).
const (
	KeyTypeOKP       int64 = 1
	KeyTypeEC2       int64 = 2
	KeyTypeRSA       int64 = 3
	KeyTypeSymmetric int64 = 4
	KeyTypeAKP       int64 = 7
)

// Curve identifies a registered COSE elliptic curve (IANA "COSE Elliptic Curves").
type Curve int64

const (
	CurveP256            Curve = 1
	CurveP384            Curve = 2
	CurveP521            Curve = 3
	CurveX25519          Curve = 4
	CurveX448            Curve = 5
	CurveEd25519         Curve = 6
	CurveEd448           Curve = 7
	CurveSecp256k1       Curve = 8
	CurveBrainpoolP256r1 Curve = 256
	CurveBrainpoolP320r1 Curve = 257
	CurveBrainpoolP384r1 Curve = 258
	CurveBrainpoolP512r1 Curve = 259
)

// AllCurves lists every registered COSE curve in registry order.
var AllCurves = []Curve{
	CurveP256,
	CurveP384,
	CurveP521,
	CurveX25519,
	CurveX448,
	CurveEd25519,
	CurveEd448,
	CurveSecp256k1,
	CurveBrainpoolP256r1,
	CurveBrainpoolP320r1,
	CurveBrainpoolP384r1,
	CurveBrainpoolP512r1,
}

// WeierstrassParams holds the prime-field short Weierstrass parameters
// y^2 = x^3 + a*x + b (mod p) for an EC2 curve.
type WeierstrassParams struct {
	PHex  string
	AHex  string
	BHex  string
	GxHex string
	GyHex string
	NHex  string
}

// ID returns the IANA COSE Elliptic Curves integer identifier.
func (c Curve) ID() int64 { return int64(c) }

// Name returns the registered case-sensitive curve name.
func (c Curve) Name() string {
	switch c {
	case CurveP256:
		return "P-256"
	case CurveP384:
		return "P-384"
	case CurveP521:
		return "P-521"
	case CurveX25519:
		return "X25519"
	case CurveX448:
		return "X448"
	case CurveEd25519:
		return "Ed25519"
	case CurveEd448:
		return "Ed448"
	case CurveSecp256k1:
		return "secp256k1"
	case CurveBrainpoolP256r1:
		return "brainpoolP256r1"
	case CurveBrainpoolP320r1:
		return "brainpoolP320r1"
	case CurveBrainpoolP384r1:
		return "brainpoolP384r1"
	case CurveBrainpoolP512r1:
		return "brainpoolP512r1"
	default:
		return ""
	}
}

func (c Curve) String() string { return c.Name() }

// KeyType returns KeyTypeEC2 or KeyTypeOKP.
func (c Curve) KeyType() int64 {
	switch c {
	case CurveX25519, CurveX448, CurveEd25519, CurveEd448:
		return KeyTypeOKP
	default:
		return KeyTypeEC2
	}
}

// FieldSize returns the coordinate or public-key width in bytes.
func (c Curve) FieldSize() int {
	switch c {
	case CurveP256, CurveSecp256k1, CurveBrainpoolP256r1, CurveX25519, CurveEd25519:
		return 32
	case CurveBrainpoolP320r1:
		return 40
	case CurveP384, CurveBrainpoolP384r1:
		return 48
	case CurveX448:
		return 56
	case CurveEd448:
		return 57
	case CurveBrainpoolP512r1:
		return 64
	case CurveP521:
		return 66
	default:
		return 0
	}
}

// OrderSize returns the private scalar / signature component width in bytes.
func (c Curve) OrderSize() int { return c.FieldSize() }

// IsEC2 reports whether the curve is an EC2 short Weierstrass curve.
func (c Curve) IsEC2() bool { return c.KeyType() == KeyTypeEC2 && c.FieldSize() > 0 }

// IsEdDSA reports whether the curve is Ed25519 or Ed448.
func (c Curve) IsEdDSA() bool { return c == CurveEd25519 || c == CurveEd448 }

// IsECDH reports whether the curve supports ECDH key agreement.
func (c Curve) IsECDH() bool { return c.IsEC2() || c == CurveX25519 || c == CurveX448 }

// CurveFromID looks up a curve by its IANA COSE identifier.
func CurveFromID(id int64) (Curve, bool) {
	for _, c := range AllCurves {
		if c.ID() == id {
			return c, true
		}
	}
	return 0, false
}

// CurveFromName looks up a curve by its case-sensitive registered name.
func CurveFromName(name string) (Curve, bool) {
	for _, c := range AllCurves {
		if c.Name() == name {
			return c, true
		}
	}
	return 0, false
}

// CurveFromOID looks up an EC2 curve by its X.509 named curve OID.
func CurveFromOID(oid string) (Curve, bool) {
	switch oid {
	case "1.2.840.10045.3.1.7":
		return CurveP256, true
	case "1.3.132.0.34":
		return CurveP384, true
	case "1.3.132.0.35":
		return CurveP521, true
	case "1.3.132.0.10":
		return CurveSecp256k1, true
	case "1.3.36.3.3.2.8.1.1.7":
		return CurveBrainpoolP256r1, true
	case "1.3.36.3.3.2.8.1.1.9":
		return CurveBrainpoolP320r1, true
	case "1.3.36.3.3.2.8.1.1.11":
		return CurveBrainpoolP384r1, true
	case "1.3.36.3.3.2.8.1.1.13":
		return CurveBrainpoolP512r1, true
	default:
		return 0, false
	}
}

// OID returns the X.509 named curve OID for EC2 curves.
func (c Curve) OID() (string, bool) {
	switch c {
	case CurveP256:
		return "1.2.840.10045.3.1.7", true
	case CurveP384:
		return "1.3.132.0.34", true
	case CurveP521:
		return "1.3.132.0.35", true
	case CurveSecp256k1:
		return "1.3.132.0.10", true
	case CurveBrainpoolP256r1:
		return "1.3.36.3.3.2.8.1.1.7", true
	case CurveBrainpoolP320r1:
		return "1.3.36.3.3.2.8.1.1.9", true
	case CurveBrainpoolP384r1:
		return "1.3.36.3.3.2.8.1.1.11", true
	case CurveBrainpoolP512r1:
		return "1.3.36.3.3.2.8.1.1.13", true
	default:
		return "", false
	}
}

// WeierstrassParams returns the domain parameters for EC2 curves
// (SEC 2 / FIPS 186-4 / RFC 5639).
func (c Curve) WeierstrassParams() (WeierstrassParams, bool) {
	switch c {
	case CurveP256:
		return WeierstrassParams{
			PHex:  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
			AHex:  "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
			BHex:  "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
			GxHex: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
			GyHex: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
			NHex:  "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
		}, true
	case CurveP384:
		return WeierstrassParams{
			PHex:  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
			AHex:  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
			BHex:  "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
			GxHex: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
			GyHex: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
			NHex:  "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
		}, true
	case CurveP521:
		return WeierstrassParams{
			PHex:  "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			AHex:  "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
			BHex:  "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
			GxHex: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
			GyHex: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
			NHex:  "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
		}, true
	case CurveSecp256k1:
		return WeierstrassParams{
			PHex:  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
			AHex:  "0000000000000000000000000000000000000000000000000000000000000000",
			BHex:  "0000000000000000000000000000000000000000000000000000000000000007",
			GxHex: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			GyHex: "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
			NHex:  "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		}, true
	case CurveBrainpoolP256r1:
		return WeierstrassParams{
			PHex:  "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
			AHex:  "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
			BHex:  "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
			GxHex: "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
			GyHex: "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
			NHex:  "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
		}, true
	case CurveBrainpoolP320r1:
		return WeierstrassParams{
			PHex:  "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27",
			AHex:  "3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
			BHex:  "520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6",
			GxHex: "43bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611",
			GyHex: "14fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1",
			NHex:  "d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311",
		}, true
	case CurveBrainpoolP384r1:
		return WeierstrassParams{
			PHex:  "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
			AHex:  "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
			BHex:  "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
			GxHex: "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
			GyHex: "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
			NHex:  "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
		}, true
	case CurveBrainpoolP512r1:
		return WeierstrassParams{
			PHex:  "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
			AHex:  "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
			BHex:  "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
			GxHex: "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
			GyHex: "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
			NHex:  "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
		}, true
	default:
		return WeierstrassParams{}, false
	}
}
