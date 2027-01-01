// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

const (
	// MAC0Context is the MAC_structure context for COSE_Mac0 (RFC 9052 §6.3).
	MAC0Context = "MAC0"
	// MACContext is the MAC_structure context for COSE_Mac (RFC 9052 §6.3).
	MACContext = "MAC"
)

// MacOptions configures COSE_Mac0 and COSE_Mac creation.
type MacOptions struct {
	KeyIdentifier     []byte
	OmitKeyIdentifier bool
	ExternalAAD       []byte
	DetachPayload     bool
	SkipCanonicalize  bool
	Untagged          bool
}

// MacVerifyOptions configures COSE_Mac0 and COSE_Mac verification.
type MacVerifyOptions struct {
	ExternalAAD          []byte
	DetachedPayload      []byte
	ExpectedAlgorithm    *Algorithm
	AlsoUnderstood       []mcbor.Value
	RecipientCertificate *X509Certificate
}

// Mac0 represents a COSE_Mac0 message (RFC 9052 §6.2, CBOR tag 17).
type Mac0 struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Payload              []byte // nil means detached payload
	Tag                  []byte
	IsTagged             bool
}

// NewMac0 constructs a Mac0 message.
func NewMac0(protectedBytes []byte, unprotected *Headers, payload, tag []byte, isTagged bool) (*Mac0, error) {
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	var payloadCopy []byte
	if payload != nil {
		payloadCopy = bytes.Clone(payload)
	}
	return &Mac0{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Payload:              payloadCopy,
		Tag:                  bytes.Clone(tag),
		IsTagged:             isTagged,
	}, nil
}

// IsDetached reports whether the payload is detached.
func (m *Mac0) IsDetached() bool { return m.Payload == nil }

// Algorithm returns the alg header from protected or unprotected headers.
func (m *Mac0) Algorithm() (Algorithm, bool) {
	if alg, ok := m.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return m.UnprotectedHeader.Algorithm()
}

// KeyIdentifier returns the kid header from protected or unprotected headers.
func (m *Mac0) KeyIdentifier() ([]byte, bool) {
	if kid, ok := m.ProtectedHeader.KeyIdentifier(); ok {
		return kid, true
	}
	return m.UnprotectedHeader.KeyIdentifier()
}

// Mac0ToBeMacedBytes encodes MAC_structure = ["MAC0", protected, external_aad, payload].
func Mac0ToBeMacedBytes(protectedBytes, payload, externalAAD []byte) ([]byte, error) {
	return macStructureBytes(MAC0Context, protectedBytes, payload, externalAAD)
}

func macStructureBytes(ctx string, protectedBytes, payload, externalAAD []byte) ([]byte, error) {
	if protectedBytes == nil {
		protectedBytes = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	if payload == nil {
		payload = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.TextValue(ctx),
		mcbor.BytesValue(protectedBytes),
		mcbor.BytesValue(externalAAD),
		mcbor.BytesValue(payload),
	})
	return encodePreserve(v)
}

// CreateMac0 creates a COSE_Mac0 message using a Symmetric HMAC key.
func CreateMac0(payload []byte, key *Key, opts ...MacOptions) (*Mac0, error) {
	var o MacOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil || key.Algorithm == nil {
		return nil, newError("A COSE_Mac0 message needs a MAC algorithm on its key!")
	}
	alg := *key.Algorithm
	if alg.Family() != FamilyHMAC {
		return nil, newErrorf("The COSE algorithm '%s' is not a MAC algorithm!", alg.Name())
	}
	if key.KeyType != KeyTypeSymmetric {
		return nil, newErrorf("A COSE_Mac0 message needs a Symmetric key, got key type %d!", key.KeyType)
	}
	if err := key.requireAlgorithm(alg); err != nil {
		return nil, err
	}
	if err := key.requireOperation(KeyOpMACCreate); err != nil {
		return nil, err
	}
	prot := CreateHeaders(&alg, nil)
	kid := key.KeyIdentifier
	if o.OmitKeyIdentifier {
		kid = nil
	} else if o.KeyIdentifier != nil {
		kid = o.KeyIdentifier
	}
	unprot := CreateHeaders(nil, kid)
	protBytes, err := prot.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	authenticated := bytes.Clone(payload)
	if !o.SkipCanonicalize {
		authenticated = CanonicalizePayload(payload)
	}
	if o.DetachPayload && !bytes.Equal(authenticated, payload) {
		return nil, newError("Detached payload differs from its canonical CBOR encoding!")
	}
	tbs, err := Mac0ToBeMacedBytes(protBytes, authenticated, o.ExternalAAD)
	if err != nil {
		return nil, err
	}
	kBytes, err := key.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	tag, err := macWith(alg, tbs, kBytes)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !o.DetachPayload {
		carried = authenticated
	}
	return NewMac0(protBytes, &unprot, carried, tag, !o.Untagged)
}

// Verify verifies the COSE_Mac0 tag under key.
func (m *Mac0) Verify(key *Key, opts ...MacVerifyOptions) Verification {
	var o MacVerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil {
		return VerificationFail("MAC verification key must not be nil!")
	}
	if v := VerifyCriticalHeaderParameters(m.ProtectedHeader, m.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return v
	}
	expected := o.ExpectedAlgorithm
	if expected == nil {
		expected = key.Algorithm
	}
	alg, reason := resolveAlgorithm(m.ProtectedHeader, m.UnprotectedHeader, expected, "This COSE_Mac0 message")
	if reason != "" {
		return VerificationFail(reason)
	}
	if alg.Family() != FamilyHMAC {
		return VerificationFail(fmt.Sprintf("The COSE algorithm '%s' is not a MAC algorithm!", alg.Name()))
	}
	if key.KeyType != KeyTypeSymmetric {
		return VerificationFail(fmt.Sprintf("A COSE_Mac0 message needs a Symmetric key, got key type %d!", key.KeyType))
	}
	if err := key.requireAlgorithm(alg); err != nil {
		return VerificationFail(err.Error())
	}
	if err := key.requireOperation(KeyOpMACVerify); err != nil {
		return VerificationFail(err.Error())
	}
	payload, reason := resolvePayload(m.Payload, o.DetachedPayload, "this COSE_Mac0 message")
	if reason != "" {
		return VerificationFail(reason)
	}
	tbs, err := Mac0ToBeMacedBytes(m.ProtectedHeaderBytes, payload, o.ExternalAAD)
	if err != nil {
		return VerificationFail(err.Error())
	}
	kBytes, err := key.privateKeyBytes()
	if err != nil {
		return VerificationFail(err.Error())
	}
	ok, err := verifyMacWith(alg, tbs, m.Tag, kBytes)
	if err != nil {
		return VerificationFail(err.Error())
	}
	if !ok {
		return VerificationFail("The authentication tag is not valid for this payload and this key!")
	}
	return VerificationOK()
}

// ParseMac0Bytes parses CBOR bytes as a COSE_Mac0 message.
func ParseMac0Bytes(input []byte, limits ...ParseLimits) (*Mac0, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseMac0Checked(v)
}

// ParseMac0CBOR parses a CBOR value as a COSE_Mac0 message.
func ParseMac0CBOR(v mcbor.Value, limits ...ParseLimits) (*Mac0, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseMac0Checked(v)
}

func parseMac0Checked(v mcbor.Value) (*Mac0, error) {
	isTagged := false
	msg := v
	if v.Kind == mcbor.KindTag {
		if v.TagNumber != TagMac0 || v.TagInner == nil {
			return nil, newErrorf("A COSE_Mac0 message must be tagged with CBOR tag %d, got %d!", TagMac0, v.TagNumber)
		}
		isTagged = true
		msg = *v.TagInner
	}
	if msg.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_Mac0 message must be a CBOR array, got %s!", cborTypeName(msg))
	}
	if len(msg.ArrayVal) != 4 {
		return nil, newErrorf("A COSE_Mac0 message must have 4 elements, got %d!", len(msg.ArrayVal))
	}
	protBytes, ok := cborAsBytes(msg.ArrayVal[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Mac0 must be a byte string!")
	}
	unprot, err := ParseHeaders(msg.ArrayVal[1])
	if err != nil {
		return nil, err
	}
	var payload []byte
	switch msg.ArrayVal[2].Kind {
	case mcbor.KindNull:
		payload = nil
	case mcbor.KindBytes:
		payload = msg.ArrayVal[2].BytesVal
	default:
		return nil, newError("The payload of COSE_Mac0 must be a byte string or null!")
	}
	tagBytes, ok := cborAsBytes(msg.ArrayVal[3])
	if !ok {
		return nil, newError("The authentication tag of COSE_Mac0 must be a byte string!")
	}
	return NewMac0(protBytes, &unprot, payload, tagBytes, isTagged)
}

// ToCBOR converts the Mac0 message to its CBOR value.
func (m *Mac0) ToCBOR() mcbor.Value {
	prot := m.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	payloadVal := mcbor.NullValue()
	if m.Payload != nil {
		payloadVal = mcbor.BytesValue(m.Payload)
	}
	arr := mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		m.UnprotectedHeader.ToCBOR(),
		payloadVal,
		mcbor.BytesValue(m.Tag),
	})
	if m.IsTagged {
		return mcbor.TagValue(TagMac0, arr)
	}
	return arr
}

// ToBytes encodes the Mac0 message to CBOR bytes.
func (m *Mac0) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}

// Mac represents a recipient-enveloped COSE_Mac message (RFC 9052 §6.1, CBOR tag 97).
type Mac struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Payload              []byte // nil means detached payload
	Tag                  []byte
	Recipients           []*Recipient
	IsTagged             bool
}

// NewMac constructs a COSE_Mac message requiring at least one recipient.
func NewMac(protectedBytes []byte, unprotected *Headers, payload, tag []byte, recipients []*Recipient, isTagged bool) (*Mac, error) {
	if len(recipients) == 0 {
		return nil, newError("A COSE_Mac message must carry at least one recipient!")
	}
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	var payloadCopy []byte
	if payload != nil {
		payloadCopy = bytes.Clone(payload)
	}
	recsCopy := make([]*Recipient, len(recipients))
	copy(recsCopy, recipients)
	return &Mac{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Payload:              payloadCopy,
		Tag:                  bytes.Clone(tag),
		Recipients:           recsCopy,
		IsTagged:             isTagged,
	}, nil
}

// IsDetached reports whether the payload is detached.
func (m *Mac) IsDetached() bool { return m.Payload == nil }

// Algorithm returns the alg header from protected or unprotected headers.
func (m *Mac) Algorithm() (Algorithm, bool) {
	if alg, ok := m.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return m.UnprotectedHeader.Algorithm()
}

// MacToBeMacedBytes encodes MAC_structure = ["MAC", protected, external_aad, payload].
func MacToBeMacedBytes(protectedBytes, payload, externalAAD []byte) ([]byte, error) {
	return macStructureBytes(MACContext, protectedBytes, payload, externalAAD)
}

// CreateMac creates a COSE_Mac message with contentKey and recipients.
func CreateMac(payload []byte, contentKey *Key, recipients []*Recipient, opts ...MacOptions) (*Mac, error) {
	var o MacOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if contentKey == nil || contentKey.Algorithm == nil {
		return nil, newError("A COSE_Mac message needs a MAC algorithm on its content key!")
	}
	alg := *contentKey.Algorithm
	if alg.Family() != FamilyHMAC {
		return nil, newErrorf("The COSE algorithm '%s' is not a MAC algorithm!", alg.Name())
	}
	if contentKey.KeyType != KeyTypeSymmetric {
		return nil, newErrorf("A COSE_Mac message needs a Symmetric content key, got key type %d!", contentKey.KeyType)
	}
	if err := contentKey.requireAlgorithm(alg); err != nil {
		return nil, err
	}
	if err := contentKey.requireOperation(KeyOpMACCreate); err != nil {
		return nil, err
	}
	if err := requireRecipientsCompatible(recipients, "A COSE_Mac message"); err != nil {
		return nil, err
	}
	prot := CreateHeaders(&alg, nil)
	protBytes, err := prot.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	authenticated := bytes.Clone(payload)
	if !o.SkipCanonicalize {
		authenticated = CanonicalizePayload(payload)
	}
	if o.DetachPayload && !bytes.Equal(authenticated, payload) {
		return nil, newError("Detached payload differs from its canonical CBOR encoding!")
	}
	tbs, err := MacToBeMacedBytes(protBytes, authenticated, o.ExternalAAD)
	if err != nil {
		return nil, err
	}
	kBytes, err := contentKey.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	tag, err := macWith(alg, tbs, kBytes)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !o.DetachPayload {
		carried = authenticated
	}
	return NewMac(protBytes, nil, carried, tag, recipients, !o.Untagged)
}

// Verify verifies the COSE_Mac message using key to recover the content key from a recipient.
func (m *Mac) Verify(key *Key, opts ...MacVerifyOptions) Verification {
	var o MacVerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil {
		return VerificationFail("MAC verification key must not be nil!")
	}
	if v := VerifyCriticalHeaderParameters(m.ProtectedHeader, m.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return v
	}
	alg, reason := resolveAlgorithm(m.ProtectedHeader, m.UnprotectedHeader, o.ExpectedAlgorithm, "This COSE_Mac message")
	if reason != "" {
		return VerificationFail(reason)
	}
	if alg.Family() != FamilyHMAC {
		return VerificationFail(fmt.Sprintf("The COSE algorithm '%s' is not a MAC algorithm!", alg.Name()))
	}
	payload, reason := resolvePayload(m.Payload, o.DetachedPayload, "this COSE_Mac message")
	if reason != "" {
		return VerificationFail(reason)
	}
	tbs, err := MacToBeMacedBytes(m.ProtectedHeaderBytes, payload, o.ExternalAAD)
	if err != nil {
		return VerificationFail(err.Error())
	}
	tried := 0
	for _, rec := range m.Recipients {
		if o.RecipientCertificate != nil && !rec.IsFor(o.RecipientCertificate) {
			continue
		}
		ck := rec.ContentKey(key, &alg)
		if ck == nil {
			continue
		}
		tried++
		if ok, err := verifyMacWith(alg, tbs, m.Tag, ck); err == nil && ok {
			return VerificationOK()
		}
	}
	if tried == 0 {
		return VerificationFail("None of the recipients of this COSE_Mac message yielded a content key for the given key!")
	}
	return VerificationFail("A recipient yielded a content key, and the authentication tag is not valid under it!")
}

// ParseMacBytes parses CBOR bytes as a COSE_Mac message.
func ParseMacBytes(input []byte, limits ...ParseLimits) (*Mac, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseMacChecked(v, lim)
}

// ParseMacCBOR parses a CBOR value as a COSE_Mac message.
func ParseMacCBOR(v mcbor.Value, limits ...ParseLimits) (*Mac, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseMacChecked(v, lim)
}

func parseMacChecked(v mcbor.Value, lim ParseLimits) (*Mac, error) {
	isTagged := false
	msg := v
	if v.Kind == mcbor.KindTag {
		if v.TagNumber != TagMac || v.TagInner == nil {
			return nil, newErrorf("A COSE_Mac message must be tagged with CBOR tag %d, got %d!", TagMac, v.TagNumber)
		}
		isTagged = true
		msg = *v.TagInner
	}
	if msg.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_Mac message must be a CBOR array, got %s!", cborTypeName(msg))
	}
	if len(msg.ArrayVal) != 5 {
		return nil, newErrorf("A COSE_Mac message must have 5 elements, got %d!", len(msg.ArrayVal))
	}
	protBytes, ok := cborAsBytes(msg.ArrayVal[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Mac must be a byte string!")
	}
	unprot, err := ParseHeaders(msg.ArrayVal[1])
	if err != nil {
		return nil, err
	}
	var payload []byte
	switch msg.ArrayVal[2].Kind {
	case mcbor.KindNull:
		payload = nil
	case mcbor.KindBytes:
		payload = msg.ArrayVal[2].BytesVal
	default:
		return nil, newError("The payload of COSE_Mac must be a byte string or null!")
	}
	tagBytes, ok := cborAsBytes(msg.ArrayVal[3])
	if !ok {
		return nil, newError("The authentication tag of COSE_Mac must be a byte string!")
	}
	if msg.ArrayVal[4].Kind != mcbor.KindArray {
		return nil, newError("A COSE_Mac message must carry a non-empty array of recipients!")
	}
	recs, err := parseRecipients(msg.ArrayVal[4].ArrayVal, lim)
	if err != nil {
		return nil, err
	}
	return NewMac(protBytes, &unprot, payload, tagBytes, recs, isTagged)
}

// ToCBOR converts the Mac message to its CBOR value.
func (m *Mac) ToCBOR() mcbor.Value {
	prot := m.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	payloadVal := mcbor.NullValue()
	if m.Payload != nil {
		payloadVal = mcbor.BytesValue(m.Payload)
	}
	recs := make([]mcbor.Value, len(m.Recipients))
	for i, r := range m.Recipients {
		recs[i] = r.ToCBOR()
	}
	arr := mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		m.UnprotectedHeader.ToCBOR(),
		payloadVal,
		mcbor.BytesValue(m.Tag),
		mcbor.ArrayValue(recs),
	})
	if m.IsTagged {
		return mcbor.TagValue(TagMac, arr)
	}
	return arr
}

// ToBytes encodes the Mac message to CBOR bytes.
func (m *Mac) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}
