// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// Signature represents a COSE_Signature (RFC 9052 §4.1) or COSE_Countersignature (RFC 9338).
type Signature struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Signature            []byte
}

// NewSignature constructs a Signature, parsing its protected header bytes.
func NewSignature(protectedBytes []byte, unprotected *Headers, signature []byte) (*Signature, error) {
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	return &Signature{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Signature:            bytes.Clone(signature),
	}, nil
}

// Algorithm returns the signature's algorithm from protected or unprotected headers.
func (s *Signature) Algorithm() (Algorithm, bool) {
	if alg, ok := s.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return s.UnprotectedHeader.Algorithm()
}

// KeyIdentifier returns the signature's kid from protected or unprotected headers.
func (s *Signature) KeyIdentifier() ([]byte, bool) {
	if kid, ok := s.ProtectedHeader.KeyIdentifier(); ok {
		return kid, true
	}
	return s.UnprotectedHeader.KeyIdentifier()
}

// Equal reports deep structural equality between two Signature instances.
func (s *Signature) Equal(other *Signature) bool {
	if s == other {
		return true
	}
	if s == nil || other == nil {
		return false
	}
	return bytes.Equal(s.ProtectedHeaderBytes, other.ProtectedHeaderBytes) &&
		s.UnprotectedHeader.ToCBOR().Equal(other.UnprotectedHeader.ToCBOR()) &&
		bytes.Equal(s.Signature, other.Signature)
}

// ParseSignatureCBOR parses a 3-element CBOR array as a COSE_Signature.
func ParseSignatureCBOR(v mcbor.Value) (*Signature, error) {
	if v.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_Signature must be a CBOR array, got %s!", cborTypeName(v))
	}
	if len(v.ArrayVal) != 3 {
		return nil, newErrorf("A COSE_Signature must have 3 elements, got %d!", len(v.ArrayVal))
	}
	protBytes, ok := cborAsBytes(v.ArrayVal[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Signature must be a byte string!")
	}
	unprot, err := ParseHeaders(v.ArrayVal[1])
	if err != nil {
		return nil, err
	}
	sigBytes, ok := cborAsBytes(v.ArrayVal[2])
	if !ok {
		return nil, newError("The signature of COSE_Signature must be a byte string!")
	}
	return NewSignature(protBytes, &unprot, sigBytes)
}

// ToCBOR encodes the Signature as a 3-element CBOR array.
func (s *Signature) ToCBOR() mcbor.Value {
	prot := s.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	sig := s.Signature
	if sig == nil {
		sig = []byte{}
	}
	return mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		s.UnprotectedHeader.ToCBOR(),
		mcbor.BytesValue(sig),
	})
}

// ToBytes encodes the Signature as CBOR bytes.
func (s *Signature) ToBytes() ([]byte, error) {
	return encodePreserve(s.ToCBOR())
}
