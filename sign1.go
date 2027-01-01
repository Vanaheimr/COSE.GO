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
	// Signature1Context is the Sig_structure context for COSE_Sign1 (RFC 9052 §4.4).
	Signature1Context = "Signature1"
	// CounterSignatureV2Context is the Countersign_structure context for RFC 9338 v2 countersignatures.
	CounterSignatureV2Context = "CounterSignatureV2"
	// CounterSignatureV1Context is the deprecated RFC 8152 countersignature context.
	CounterSignatureV1Context = "CounterSignature"
)

// SignOptions configures COSE_Sign1 / COSE_Sign signing and countersigning.
type SignOptions struct {
	// KeyIdentifier overrides kid in unprotected headers.
	// Set OmitKeyIdentifier=true to omit kid even when the key carries one.
	KeyIdentifier       []byte
	OmitKeyIdentifier   bool
	ExternalAAD         []byte
	DetachPayload       bool
	Untagged            bool
	SkipCanonicalize    bool
	Salt                []byte
}

// VerifyOptions configures COSE_Sign1 / COSE_Sign / countersignature verification.
type VerifyOptions struct {
	ExternalAAD          []byte
	DetachedPayload      []byte
	ExpectedAlgorithm    *Algorithm
	AlsoUnderstood       []mcbor.Value
	MaxVerificationPairs *int
}

func (o VerifyOptions) maxPairs() int {
	if o.MaxVerificationPairs != nil {
		return *o.MaxVerificationPairs
	}
	return 4096
}

// CertificateChainVerification is the outcome of verifying a signature against x5chain.
type CertificateChainVerification struct {
	Verified bool
	Signer   *X509Certificate
	Reason   string
}

// Sign1 represents a COSE_Sign1 message (RFC 9052 §4.2, CBOR tag 18).
type Sign1 struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Payload              []byte // nil means detached payload (CBOR null)
	Signature            []byte
	IsTagged             bool
}

// NewSign1 constructs a Sign1 message, parsing protectedBytes into ProtectedHeader.
func NewSign1(protectedBytes []byte, unprotected *Headers, payload, signature []byte, isTagged bool) (*Sign1, error) {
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
	return &Sign1{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Payload:              payloadCopy,
		Signature:            bytes.Clone(signature),
		IsTagged:             isTagged,
	}, nil
}

// IsDetached reports whether the message payload is detached (CBOR null).
func (m *Sign1) IsDetached() bool { return m.Payload == nil }

// Algorithm returns the alg header from protected or unprotected headers.
func (m *Sign1) Algorithm() (Algorithm, bool) {
	if alg, ok := m.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return m.UnprotectedHeader.Algorithm()
}

// KeyIdentifier returns the kid header from protected or unprotected headers.
func (m *Sign1) KeyIdentifier() ([]byte, bool) {
	if kid, ok := m.ProtectedHeader.KeyIdentifier(); ok {
		return kid, true
	}
	return m.UnprotectedHeader.KeyIdentifier()
}

// Sign1ToBeSignedBytes encodes Sig_structure = ["Signature1", protected, external_aad, payload].
func Sign1ToBeSignedBytes(protectedBytes, payload, externalAAD []byte) ([]byte, error) {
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
		mcbor.TextValue(Signature1Context),
		mcbor.BytesValue(protectedBytes),
		mcbor.BytesValue(externalAAD),
		mcbor.BytesValue(payload),
	})
	return encodePreserve(v)
}

// ToBeSigned encodes Sig_structure for this Sign1 message.
func (m *Sign1) ToBeSigned(externalAAD, detachedPayload []byte) ([]byte, error) {
	payload, reason := resolvePayload(m.Payload, detachedPayload, "this COSE_Sign1 message")
	if reason != "" {
		return nil, newError(reason)
	}
	return Sign1ToBeSignedBytes(m.ProtectedHeaderBytes, payload, externalAAD)
}

func effectiveKID(key *Key, opts SignOptions) []byte {
	if opts.OmitKeyIdentifier {
		return nil
	}
	if opts.KeyIdentifier != nil {
		return opts.KeyIdentifier
	}
	return key.KeyIdentifier
}

// SignPayload signs payload into a COSE_Sign1 message placing alg in protected headers
// and kid (if present) in unprotected headers.
func SignPayload(payload []byte, key *Key, opts ...SignOptions) (*Sign1, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil || key.Algorithm == nil {
		return nil, newError("The COSE key does not name the signature algorithm to use!")
	}
	alg := *key.Algorithm
	prot := CreateHeaders(&alg, nil)
	unprot := CreateHeaders(nil, effectiveKID(key, o))
	return SignPayloadWithHeaders(payload, key, prot, &unprot, nil, o)
}

// SignPayloadWithApplicationAlgorithm signs payload with an empty protected header bucket,
// using the key's algorithm via application context.
func SignPayloadWithApplicationAlgorithm(payload []byte, key *Key, opts ...SignOptions) (*Sign1, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil || key.Algorithm == nil {
		return nil, newError("The COSE key does not name the signature algorithm to use!")
	}
	alg := *key.Algorithm
	unprot := CreateHeaders(nil, effectiveKID(key, o))
	return SignPayloadWithHeaders(payload, key, EmptyHeaders(), &unprot, &alg, o)
}

// SignPayloadWithHeaders signs payload with explicit protected and unprotected headers.
func SignPayloadWithHeaders(payload []byte, key *Key, protected Headers, unprotected *Headers, applicationAlg *Algorithm, opts ...SignOptions) (*Sign1, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil {
		return nil, newError("Signing key must not be nil!")
	}
	stated, hasStated := protected.Algorithm()
	if applicationAlg != nil && hasStated && stated != *applicationAlg {
		return nil, newErrorf("The protected header bucket names '%s', but the application context names '%s'!",
			stated.Name(), applicationAlg.Name())
	}
	var alg Algorithm
	switch {
	case hasStated:
		alg = stated
	case applicationAlg != nil:
		alg = *applicationAlg
	default:
		return nil, newError("Neither the protected header bucket nor the application context names the signature algorithm!")
	}
	if !protected.PermitsAlgorithm(alg) || (unprotected != nil && !unprotected.PermitsAlgorithm(alg)) {
		return nil, newError("Conflicting or unsupported alg header!")
	}

	protBytes, err := protected.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	signedPayload := bytes.Clone(payload)
	if !o.SkipCanonicalize {
		signedPayload = CanonicalizePayload(payload)
	}
	if o.DetachPayload && !bytes.Equal(signedPayload, payload) {
		return nil, newError("Detached payload differs from its canonical CBOR encoding: canonicalize first or set SkipCanonicalize!")
	}

	tbs, err := Sign1ToBeSignedBytes(protBytes, signedPayload, o.ExternalAAD)
	if err != nil {
		return nil, err
	}
	sig, err := signWithKey(alg, key, tbs, o.Salt)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !o.DetachPayload {
		carried = signedPayload
	}
	return NewSign1(protBytes, unprotected, carried, sig, !o.Untagged)
}

// Verify checks the Sign1 signature under key.
func (m *Sign1) Verify(key *Key, opts ...VerifyOptions) Verification {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil {
		return VerificationFail("Verification key must not be nil!")
	}
	if v := VerifyCriticalHeaderParameters(m.ProtectedHeader, m.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return v
	}
	expected := o.ExpectedAlgorithm
	if expected == nil {
		expected = key.Algorithm
	}
	alg, reason := resolveAlgorithm(m.ProtectedHeader, m.UnprotectedHeader, expected, "This COSE_Sign1 message")
	if reason != "" {
		return VerificationFail(reason)
	}
	payload, reason := resolvePayload(m.Payload, o.DetachedPayload, "this COSE_Sign1 message")
	if reason != "" {
		return VerificationFail(reason)
	}
	tbs, err := Sign1ToBeSignedBytes(m.ProtectedHeaderBytes, payload, o.ExternalAAD)
	if err != nil {
		return VerificationFail(err.Error())
	}
	return verifySignature(alg, key, tbs, m.Signature)
}

// CertificateChain extracts x5chain (label 33) from protected or unprotected headers.
func (m *Sign1) CertificateChain() (*CertificateChain, error) {
	return certificateChainOf(m.ProtectedHeader, m.UnprotectedHeader)
}

// CertificateThumbprint extracts x5t (label 34) from protected or unprotected headers.
func (m *Sign1) CertificateThumbprint() (*CertificateHash, error) {
	return certificateThumbprintOf(m.ProtectedHeader, m.UnprotectedHeader)
}

// VerifyWithCertificateChain validates x5chain (and x5t if present) against trustAnchors
// and verifies the signature using the end-entity certificate's public key.
func (m *Sign1) VerifyWithCertificateChain(trustAnchors []*X509Certificate, verifyOpts VerifyOptions, chainOpts ChainValidationOptions) CertificateChainVerification {
	return verifyCertifiedSigner(
		m.ProtectedHeader,
		m.UnprotectedHeader,
		trustAnchors,
		verifyOpts,
		chainOpts,
		"This COSE_Sign1 message",
		func(key *Key, understood []mcbor.Value) Verification {
			vo := verifyOpts
			vo.AlsoUnderstood = understood
			return m.Verify(key, vo)
		},
	)
}

// Countersignatures extracts RFC 9338 v2 countersignatures (unprotected label 11).
func (m *Sign1) Countersignatures() ([]*Signature, error) {
	return m.countersignaturesAt(HeaderCounterSignatureV2, "The countersignature header parameter must be a COSE_Countersignature or an array of them!")
}

// RFC8152Countersignatures extracts deprecated RFC 8152 countersignatures (unprotected label 7).
func (m *Sign1) RFC8152Countersignatures() ([]*Signature, error) {
	return m.countersignaturesAt(HeaderCounterSignature, "The RFC 8152 counter signature header parameter must be a COSE_Signature or an array of them!")
}

func (m *Sign1) countersignaturesAt(labelID int64, notAnArray string) ([]*Signature, error) {
	val, ok := m.UnprotectedHeader.GetInt(labelID)
	if !ok {
		return nil, nil
	}
	if val.Kind != mcbor.KindArray {
		return nil, newError(notAnArray)
	}
	if len(val.ArrayVal) > 0 && val.ArrayVal[0].Kind == mcbor.KindArray {
		out := make([]*Signature, len(val.ArrayVal))
		for i, item := range val.ArrayVal {
			sig, err := ParseSignatureCBOR(item)
			if err != nil {
				return nil, err
			}
			out[i] = sig
		}
		return out, nil
	}
	sig, err := ParseSignatureCBOR(val)
	if err != nil {
		return nil, err
	}
	return []*Signature{sig}, nil
}

// CounterSignatureV2ToBeSignedBytes encodes RFC 9338 Countersign_structure.
func CounterSignatureV2ToBeSignedBytes(bodyProtected, countersigProtected, payload, signature, externalAAD []byte) ([]byte, error) {
	if bodyProtected == nil {
		bodyProtected = []byte{}
	}
	if countersigProtected == nil {
		countersigProtected = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	if payload == nil {
		payload = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.TextValue(CounterSignatureV2Context),
		mcbor.BytesValue(bodyProtected),
		mcbor.BytesValue(countersigProtected),
		mcbor.BytesValue(externalAAD),
		mcbor.BytesValue(payload),
		mcbor.ArrayValue([]mcbor.Value{mcbor.BytesValue(signature)}),
	})
	return encodePreserve(v)
}

// RFC8152CounterSignatureToBeSignedBytes encodes deprecated RFC 8152 CounterSignature structure.
func RFC8152CounterSignatureToBeSignedBytes(bodyProtected, countersigProtected, payload, externalAAD []byte) ([]byte, error) {
	if bodyProtected == nil {
		bodyProtected = []byte{}
	}
	if countersigProtected == nil {
		countersigProtected = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	if payload == nil {
		payload = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.TextValue(CounterSignatureV1Context),
		mcbor.BytesValue(bodyProtected),
		mcbor.BytesValue(countersigProtected),
		mcbor.BytesValue(externalAAD),
		mcbor.BytesValue(payload),
	})
	return encodePreserve(v)
}

// ToBeCountersigned encodes the RFC 9338 Countersign_structure for one v2 countersignature.
func (m *Sign1) ToBeCountersigned(cs *Signature, externalAAD, detachedPayload []byte) ([]byte, error) {
	payload, reason := resolvePayload(m.Payload, detachedPayload, "this COSE_Sign1 message")
	if reason != "" {
		return nil, newError(reason)
	}
	return CounterSignatureV2ToBeSignedBytes(m.ProtectedHeaderBytes, cs.ProtectedHeaderBytes, payload, m.Signature, externalAAD)
}

// AddCountersignature returns a copy of this Sign1 with one more RFC 9338 v2 countersignature (label 11).
func (m *Sign1) AddCountersignature(key *Key, detachedPayload []byte, opts ...SignOptions) (*Sign1, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil || key.Algorithm == nil {
		return nil, newError("The COSE key does not name the signature algorithm to use!")
	}
	alg := *key.Algorithm
	protBytes, err := CreateHeaders(&alg, nil).ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	payload, reason := resolvePayload(m.Payload, detachedPayload, "this COSE_Sign1 message")
	if reason != "" {
		return nil, newError(reason)
	}
	tbs, err := CounterSignatureV2ToBeSignedBytes(m.ProtectedHeaderBytes, protBytes, payload, m.Signature, o.ExternalAAD)
	if err != nil {
		return nil, err
	}
	sigBytes, err := signWithKey(alg, key, tbs, o.Salt)
	if err != nil {
		return nil, err
	}
	unprot := CreateHeaders(nil, effectiveKID(key, o))
	added, err := NewSignature(protBytes, &unprot, sigBytes)
	if err != nil {
		return nil, err
	}
	all, err := m.Countersignatures()
	if err != nil {
		return nil, err
	}
	all = append(all, added)
	var cborVal mcbor.Value
	if len(all) == 1 {
		cborVal = all[0].ToCBOR()
	} else {
		items := make([]mcbor.Value, len(all))
		for i, cs := range all {
			items[i] = cs.ToCBOR()
		}
		cborVal = mcbor.ArrayValue(items)
	}
	newUnprot, err := m.UnprotectedHeader.Set(IntLabel(HeaderCounterSignatureV2), cborVal)
	if err != nil {
		return nil, err
	}
	return NewSign1(m.ProtectedHeaderBytes, &newUnprot, m.Payload, m.Signature, m.IsTagged)
}

// VerifyCountersignature verifies one RFC 9338 v2 countersignature (label 11).
func (m *Sign1) VerifyCountersignature(cs *Signature, key *Key, opts ...VerifyOptions) Verification {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return m.verifyAnyCountersig(cs, key, o, func(payload []byte) ([]byte, error) {
		return CounterSignatureV2ToBeSignedBytes(m.ProtectedHeaderBytes, cs.ProtectedHeaderBytes, payload, m.Signature, o.ExternalAAD)
	})
}

// VerifyRFC8152Countersignature verifies one deprecated RFC 8152 countersignature (label 7).
func (m *Sign1) VerifyRFC8152Countersignature(cs *Signature, key *Key, opts ...VerifyOptions) Verification {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return m.verifyAnyCountersig(cs, key, o, func(payload []byte) ([]byte, error) {
		return RFC8152CounterSignatureToBeSignedBytes(m.ProtectedHeaderBytes, cs.ProtectedHeaderBytes, payload, o.ExternalAAD)
	})
}

func (m *Sign1) verifyAnyCountersig(cs *Signature, key *Key, o VerifyOptions, buildTBS func([]byte) ([]byte, error)) Verification {
	if cs == nil || key == nil {
		return VerificationFail("Countersignature and key must not be nil!")
	}
	if v := VerifyCriticalHeaderParameters(cs.ProtectedHeader, cs.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return v
	}
	expected := o.ExpectedAlgorithm
	if expected == nil {
		expected = key.Algorithm
	}
	alg, reason := resolveAlgorithm(cs.ProtectedHeader, cs.UnprotectedHeader, expected, "This countersignature")
	if reason != "" {
		return VerificationFail(reason)
	}
	payload, reason := resolvePayload(m.Payload, o.DetachedPayload, "this COSE_Sign1 message")
	if reason != "" {
		return VerificationFail(reason)
	}
	tbs, err := buildTBS(payload)
	if err != nil {
		return VerificationFail(err.Error())
	}
	return verifySignature(alg, key, tbs, cs.Signature)
}

// ParseSign1Bytes parses CBOR bytes as a COSE_Sign1 message.
func ParseSign1Bytes(input []byte, limits ...ParseLimits) (*Sign1, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseSign1Checked(v, lim)
}

// ParseSign1CBOR parses an already-decoded CBOR value as a COSE_Sign1 message.
func ParseSign1CBOR(v mcbor.Value, limits ...ParseLimits) (*Sign1, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseSign1Checked(v, lim)
}

func parseSign1Checked(v mcbor.Value, lim ParseLimits) (*Sign1, error) {
	isTagged := false
	msg := v
	if v.Kind == mcbor.KindTag {
		if v.TagNumber != TagSign1 || v.TagInner == nil {
			return nil, newErrorf("A COSE_Sign1 message must be tagged with CBOR tag %d, got %d!", TagSign1, v.TagNumber)
		}
		isTagged = true
		msg = *v.TagInner
	}
	if msg.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_Sign1 message must be a CBOR array, but was a CBOR %s!", cborTypeName(msg))
	}
	if len(msg.ArrayVal) != 4 {
		return nil, newErrorf("A COSE_Sign1 message must have 4 elements, got %d!", len(msg.ArrayVal))
	}
	protBytes, ok := cborAsBytes(msg.ArrayVal[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Sign1 must be a byte string!")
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
		return nil, newError("The payload of COSE_Sign1 must be a byte string or null!")
	}
	sigBytes, ok := cborAsBytes(msg.ArrayVal[3])
	if !ok {
		return nil, newError("The signature of COSE_Sign1 must be a byte string!")
	}

	sigCount := 1
	for _, id := range []int64{HeaderCounterSignature, HeaderCounterSignatureV2} {
		if counter, ok := unprot.GetInt(id); ok {
			if counter.Kind == mcbor.KindArray && len(counter.ArrayVal) > 0 && counter.ArrayVal[0].Kind == mcbor.KindArray {
				sigCount += len(counter.ArrayVal)
			} else {
				sigCount++
			}
		}
	}
	if sigCount > lim.MaxSignatures {
		return nil, newErrorf("COSE signature count limit exceeded (maximum %d)!", lim.MaxSignatures)
	}
	return NewSign1(protBytes, &unprot, payload, sigBytes, isTagged)
}

// ToCBOR converts the Sign1 message to its CBOR value.
func (m *Sign1) ToCBOR() mcbor.Value {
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
		mcbor.BytesValue(m.Signature),
	})
	if m.IsTagged {
		return mcbor.TagValue(TagSign1, arr)
	}
	return arr
}

// ToBytes encodes the Sign1 message to CBOR bytes.
func (m *Sign1) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}

// Detach returns a copy with a detached (nil) payload.
func (m *Sign1) Detach() (*Sign1, error) {
	return NewSign1(m.ProtectedHeaderBytes, &m.UnprotectedHeader, nil, m.Signature, m.IsTagged)
}

// Attach returns a copy with payload attached.
func (m *Sign1) Attach(payload []byte) (*Sign1, error) {
	if m.Payload != nil && !bytes.Equal(m.Payload, payload) {
		return nil, newError("This COSE_Sign1 message already carries a different payload!")
	}
	return NewSign1(m.ProtectedHeaderBytes, &m.UnprotectedHeader, payload, m.Signature, m.IsTagged)
}

func verifySignature(alg Algorithm, key *Key, toBeSigned, sig []byte) Verification {
	ok, err := verifyWithKey(alg, key, toBeSigned, sig)
	if err != nil {
		return VerificationFail(err.Error())
	}
	if !ok {
		return VerificationFail("The signature is not valid for this payload and this key!")
	}
	return VerificationOK()
}

func verifyCertifiedSigner(
	protected, unprotected Headers,
	trustAnchors []*X509Certificate,
	verifyOpts VerifyOptions,
	chainOpts ChainValidationOptions,
	what string,
	verifyFn func(*Key, []mcbor.Value) Verification,
) CertificateChainVerification {
	understood := make([]mcbor.Value, 0, len(verifyOpts.AlsoUnderstood)+2)
	understood = append(understood, verifyOpts.AlsoUnderstood...)
	understood = append(understood, IntLabel(HeaderX5Chain), IntLabel(HeaderX5T))

	if v := VerifyCriticalHeaderParameters(protected, unprotected, understood); !v.Verified {
		return CertificateChainVerification{Verified: false, Reason: v.Reason}
	}
	if rawChain, ok := x5chainOf(protected, unprotected); ok && rawChain.Kind == mcbor.KindArray {
		if v := checkChainLength(len(rawChain.ArrayVal), chainOpts); !v.Verified {
			return CertificateChainVerification{Verified: false, Reason: v.Reason}
		}
	}

	chain, err := certificateChainOf(protected, unprotected)
	if err != nil {
		return CertificateChainVerification{Verified: false, Reason: err.Error()}
	}
	if chain == nil {
		return CertificateChainVerification{Verified: false, Reason: fmt.Sprintf("%s carries no certificate chain!", what)}
	}

	tp, err := certificateThumbprintOf(protected, unprotected)
	if err != nil {
		return CertificateChainVerification{Verified: false, Reason: err.Error()}
	}
	if tp != nil {
		if v := tp.Matches(chain.EndEntity()); !v.Verified {
			return CertificateChainVerification{Verified: false, Reason: v.Reason}
		}
	}

	if chainOpts.RequireProtectedCertificate && !protected.HasInt(HeaderX5Chain) && !protected.HasInt(HeaderX5T) {
		return CertificateChainVerification{
			Verified: false,
			Reason:   fmt.Sprintf(`%s does not protect its end-entity certificate: neither "x5chain" nor "x5t" is in its protected header [RFC 9360, Section 2]!`, what),
		}
	}

	if v := chain.Validate(trustAnchors, chainOpts); !v.Verified {
		return CertificateChainVerification{Verified: false, Reason: v.Reason}
	}

	if chain.EndEntity().RestrictedToRSASSAPSS {
		if alg, reason := resolveAlgorithm(protected, unprotected, verifyOpts.ExpectedAlgorithm, what); reason == "" {
			if alg.Family() != FamilyRSAPSS {
				return CertificateChainVerification{
					Verified: false,
					Reason: fmt.Sprintf("The end-entity certificate '%s' restricts its key to RSASSA-PSS, but this message uses '%s' [RFC 4055, Section 3.1]!",
						chain.EndEntity().Subject.FormatDN(), alg.Name()),
				}
			}
		}
	}

	res := verifyFn(chain.PublicKey(), understood)
	if !res.Verified {
		return CertificateChainVerification{Verified: false, Reason: res.Reason}
	}
	return CertificateChainVerification{Verified: true, Signer: chain.EndEntity()}
}
