// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"fmt"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// COSE CBOR tags (RFC 9052 §2).
const (
	TagEncrypt0 uint64 = 16
	TagMac0     uint64 = 17
	TagSign1    uint64 = 18
	TagEncrypt  uint64 = 96
	TagMac      uint64 = 97
	TagSign     uint64 = 98
)

// Registered COSE header parameter labels (RFC 9052, RFC 9053, RFC 9338, RFC 9360).
const (
	HeaderAlgorithm          int64 = 1
	HeaderCritical           int64 = 2
	HeaderContentType        int64 = 3
	HeaderKeyIdentifier      int64 = 4
	HeaderIV                 int64 = 5
	HeaderPartialIV          int64 = 6
	HeaderCounterSignature   int64 = 7
	HeaderCounterSignatureV2 int64 = 11
	HeaderX5Bag              int64 = 32
	HeaderX5Chain            int64 = 33
	HeaderX5T                int64 = 34
	HeaderX5U                int64 = 35

	// ECDH recipient header parameters (RFC 9053 §5.2, §6.3).
	HeaderEphemeralKey   int64 = -1
	HeaderStaticKey      int64 = -2
	HeaderStaticKeyID    int64 = -3
	HeaderSalt           int64 = -20
	HeaderPartyUIdentity int64 = -21
	HeaderPartyUNonce    int64 = -22
	HeaderPartyUOther    int64 = -23
	HeaderPartyVIdentity int64 = -24
	HeaderPartyVNonce    int64 = -25
	HeaderPartyVOther    int64 = -26
)

// Registered COSE key parameter labels (RFC 9052, RFC 9053, RFC 8230, RFC 9964).
const (
	KeyLabelKeyType       int64 = 1
	KeyLabelKeyIdentifier int64 = 2
	KeyLabelAlgorithm     int64 = 3
	KeyLabelKeyOperations int64 = 4

	// EC2 and OKP
	KeyLabelCurve int64 = -1
	KeyLabelX     int64 = -2
	KeyLabelY     int64 = -3
	KeyLabelD     int64 = -4

	// AKP (RFC 9964)
	KeyLabelPub  int64 = -1
	KeyLabelPriv int64 = -2

	// Symmetric (RFC 9053 §7.3)
	KeyLabelK int64 = -1

	// RSA (RFC 8230 §4)
	KeyLabelN    int64 = -1
	KeyLabelE    int64 = -2
	KeyLabelRSAD int64 = -3
	KeyLabelP    int64 = -4
	KeyLabelQ    int64 = -5
	KeyLabelDP   int64 = -6
	KeyLabelDQ   int64 = -7
	KeyLabelQInv int64 = -8
	KeyLabelOther int64 = -9
	KeyLabelRI   int64 = -10
	KeyLabelDI   int64 = -11
	KeyLabelTI   int64 = -12
)

// Registered COSE key operations (RFC 9052 §7.1).
const (
	KeyOpSign       int64 = 1
	KeyOpVerify     int64 = 2
	KeyOpEncrypt    int64 = 3
	KeyOpDecrypt    int64 = 4
	KeyOpWrapKey    int64 = 5
	KeyOpUnwrapKey  int64 = 6
	KeyOpDeriveKey  int64 = 7
	KeyOpDeriveBits int64 = 8
	KeyOpMACCreate  int64 = 9
	KeyOpMACVerify  int64 = 10
)

// IntLabel constructs an integer CBOR header label.
func IntLabel(id int64) mcbor.Value {
	return mcbor.Int64Value(id)
}

// TextLabel constructs a text CBOR header label.
func TextLabel(name string) mcbor.Value {
	return mcbor.TextValue(name)
}

// SameLabel reports whether two CBOR header labels denote the same label.
func SameLabel(left, right mcbor.Value) bool {
	if left.Kind == mcbor.KindInt && right.Kind == mcbor.KindInt {
		return left.Equal(right)
	}
	if left.Kind == mcbor.KindText && right.Kind == mcbor.KindText {
		return left.TextVal == right.TextVal
	}
	return false
}

// IsUnderstoodLabel reports whether this library intrinsically understands and
// processes the given header parameter label for RFC 9052 §3.1 `crit` checks.
//
// Note: x5chain (33) and x5t (34) are intentionally NOT in this set; they become
// understood only during VerifyWithCertificateChain. partial_iv (6), x5bag (32),
// and x5u (35) are not understood.
func IsUnderstoodLabel(label mcbor.Value) bool {
	if label.Kind != mcbor.KindInt || label.IntVal == nil || !label.IntVal.IsInt64() {
		return false
	}
	switch label.IntVal.Int64() {
	case HeaderAlgorithm,
		HeaderCritical,
		HeaderContentType,
		HeaderKeyIdentifier,
		HeaderIV,
		HeaderCounterSignature,
		HeaderCounterSignatureV2:
		return true
	default:
		return false
	}
}

// HeaderLabelName formats a header label for human-readable diagnostics.
func HeaderLabelName(label mcbor.Value) string {
	if label.Kind == mcbor.KindInt && label.IntVal != nil {
		if label.IntVal.IsInt64() {
			switch label.IntVal.Int64() {
			case HeaderAlgorithm:
				return "alg (1)"
			case HeaderCritical:
				return "crit (2)"
			case HeaderContentType:
				return "content type (3)"
			case HeaderKeyIdentifier:
				return "kid (4)"
			case HeaderIV:
				return "IV (5)"
			case HeaderPartialIV:
				return "Partial IV (6)"
			case HeaderCounterSignature:
				return "counter signature (7)"
			case HeaderCounterSignatureV2:
				return "countersign (11)"
			case HeaderX5Bag:
				return "x5bag (32)"
			case HeaderX5Chain:
				return "x5chain (33)"
			case HeaderX5T:
				return "x5t (34)"
			case HeaderX5U:
				return "x5u (35)"
			}
		}
		return label.IntVal.String()
	}
	if label.Kind == mcbor.KindText {
		return label.TextVal
	}
	return fmt.Sprintf("%v", label)
}
