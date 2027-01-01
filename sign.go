// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// SignatureContext is the Sig_structure context for COSE_Sign (RFC 9052 §4.4).
const SignatureContext = "Signature"

// KeyVerification is one verification outcome in caller key order.
type KeyVerification struct {
	KeyIndex int
	Verified bool
	Reason   string
}

// SignatureVerification holds the verification results for one COSE_Signature in wire order.
type SignatureVerification struct {
	SignatureIndex int
	Results        []KeyVerification
}

// Sign represents a multi-signer COSE_Sign message (RFC 9052 §4.1, CBOR tag 98).
type Sign struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Payload              []byte // nil means detached payload
	Signatures           []*Signature
	IsTagged             bool
}

// NewSign constructs a COSE_Sign message, requiring at least one signature.
func NewSign(protectedBytes []byte, unprotected *Headers, payload []byte, signatures []*Signature, isTagged bool) (*Sign, error) {
	if len(signatures) == 0 {
		return nil, newError("A COSE_Sign message must carry at least one signature!")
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
	sigsCopy := make([]*Signature, len(signatures))
	copy(sigsCopy, signatures)
	return &Sign{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Payload:              payloadCopy,
		Signatures:           sigsCopy,
		IsTagged:             isTagged,
	}, nil
}

// IsDetached reports whether the payload is detached (CBOR null).
func (m *Sign) IsDetached() bool { return m.Payload == nil }

// SignToBeSignedBytes encodes the 5-element Sig_structure for COSE_Sign (RFC 9052 §4.4).
func SignToBeSignedBytes(bodyProtected, sigProtected, payload, externalAAD []byte) ([]byte, error) {
	if bodyProtected == nil {
		bodyProtected = []byte{}
	}
	if sigProtected == nil {
		sigProtected = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	if payload == nil {
		payload = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.TextValue(SignatureContext),
		mcbor.BytesValue(bodyProtected),
		mcbor.BytesValue(sigProtected),
		mcbor.BytesValue(externalAAD),
		mcbor.BytesValue(payload),
	})
	return encodePreserve(v)
}

// ToBeSigned encodes the 5-element Sig_structure for one signature of this COSE_Sign message.
func (m *Sign) ToBeSigned(sig *Signature, externalAAD, detachedPayload []byte) ([]byte, error) {
	payload, reason := resolvePayload(m.Payload, detachedPayload, "this COSE_Sign message")
	if reason != "" {
		return nil, newError(reason)
	}
	return SignToBeSignedBytes(m.ProtectedHeaderBytes, sig.ProtectedHeaderBytes, payload, externalAAD)
}

// SignMulti signs payload with a first signer, returning a COSE_Sign message.
func SignMulti(payload []byte, key *Key, opts ...SignOptions) (*Sign, error) {
	return signMultiCertified(payload, key, nil, opts...)
}

// SignMultiWithCertificateChain signs payload with a first signer carrying x5chain in its signature protected header.
func SignMultiWithCertificateChain(payload []byte, key *Key, chain *CertificateChain, opts ...SignOptions) (*Sign, error) {
	return signMultiCertified(payload, key, chain, opts...)
}

func signMultiCertified(payload []byte, key *Key, chain *CertificateChain, opts ...SignOptions) (*Sign, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	signed := bytes.Clone(payload)
	if !o.SkipCanonicalize {
		signed = CanonicalizePayload(payload)
	}
	if o.DetachPayload && !bytes.Equal(signed, payload) {
		return nil, newError("Detached payload differs from its canonical CBOR encoding!")
	}
	firstSig, err := signatureOver(nil, signed, key, chain, o)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !o.DetachPayload {
		carried = signed
	}
	empty := EmptyHeaders()
	return NewSign(nil, &empty, carried, []*Signature{firstSig}, !o.Untagged)
}

// AddSignature returns a copy of this COSE_Sign message with one additional independent signer.
func (m *Sign) AddSignature(key *Key, detachedPayload []byte, opts ...SignOptions) (*Sign, error) {
	return m.addCertified(key, nil, detachedPayload, opts...)
}

// AddSignatureWithCertificateChain appends a signer carrying x5chain in its signature protected header.
func (m *Sign) AddSignatureWithCertificateChain(key *Key, chain *CertificateChain, detachedPayload []byte, opts ...SignOptions) (*Sign, error) {
	return m.addCertified(key, chain, detachedPayload, opts...)
}

func (m *Sign) addCertified(key *Key, chain *CertificateChain, detachedPayload []byte, opts ...SignOptions) (*Sign, error) {
	var o SignOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	payload, reason := resolvePayload(m.Payload, detachedPayload, "this COSE_Sign message")
	if reason != "" {
		return nil, newError(reason)
	}
	nextSig, err := signatureOver(m.ProtectedHeaderBytes, payload, key, chain, o)
	if err != nil {
		return nil, err
	}
	sigs := make([]*Signature, 0, len(m.Signatures)+1)
	sigs = append(sigs, m.Signatures...)
	sigs = append(sigs, nextSig)
	return NewSign(m.ProtectedHeaderBytes, &m.UnprotectedHeader, m.Payload, sigs, m.IsTagged)
}

func signatureOver(bodyProtected, payload []byte, key *Key, chain *CertificateChain, o SignOptions) (*Signature, error) {
	if key == nil || key.Algorithm == nil {
		return nil, newError("The COSE key does not name the signature algorithm to use!")
	}
	alg := *key.Algorithm
	prot := CreateHeaders(&alg, nil)
	if chain != nil {
		var err error
		prot, err = prot.Set(IntLabel(HeaderX5Chain), chain.ToCBOR())
		if err != nil {
			return nil, err
		}
	}
	protBytes, err := prot.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	tbs, err := SignToBeSignedBytes(bodyProtected, protBytes, payload, o.ExternalAAD)
	if err != nil {
		return nil, err
	}
	sigBytes, err := signWithKey(alg, key, tbs, o.Salt)
	if err != nil {
		return nil, err
	}
	unprot := CreateHeaders(nil, effectiveKID(key, o))
	return NewSignature(protBytes, &unprot, sigBytes)
}

func (m *Sign) containsSignature(sig *Signature) bool {
	for _, s := range m.Signatures {
		if s.Equal(sig) {
			return true
		}
	}
	return false
}

func (m *Sign) preparePayload(sig *Signature, o VerifyOptions, sigUnderstood []mcbor.Value) ([]byte, *Verification) {
	if v := VerifyCriticalHeaderParameters(m.ProtectedHeader, m.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return nil, &v
	}
	if v := VerifyCriticalHeaderParameters(sig.ProtectedHeader, sig.UnprotectedHeader, sigUnderstood); !v.Verified {
		return nil, &v
	}
	payload, reason := resolvePayload(m.Payload, o.DetachedPayload, "this COSE_Sign message")
	if reason != "" {
		v := VerificationFail(reason)
		return nil, &v
	}
	return payload, nil
}

func (m *Sign) verifierFor(sig *Signature, o VerifyOptions, externalAAD []byte, sigUnderstood []mcbor.Value) func(*Key) Verification {
	payload, fail := m.preparePayload(sig, o, sigUnderstood)
	var tbs []byte
	var tbsErr error
	var tbsComputed bool
	return func(key *Key) Verification {
		if fail != nil {
			return *fail
		}
		if key == nil {
			return VerificationFail("Verification key must not be nil!")
		}
		expected := o.ExpectedAlgorithm
		if expected == nil {
			expected = key.Algorithm
		}
		alg, reason := resolveAlgorithm(sig.ProtectedHeader, sig.UnprotectedHeader, expected, "This signature of a COSE_Sign message")
		if reason != "" {
			return VerificationFail(reason)
		}
		if !tbsComputed {
			tbs, tbsErr = SignToBeSignedBytes(m.ProtectedHeaderBytes, sig.ProtectedHeaderBytes, payload, externalAAD)
			tbsComputed = true
		}
		if tbsErr != nil {
			return VerificationFail(tbsErr.Error())
		}
		return verifySignature(alg, key, tbs, sig.Signature)
	}
}

// Verify verifies one signature of this COSE_Sign message under key.
func (m *Sign) Verify(sig *Signature, key *Key, opts ...VerifyOptions) Verification {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if !m.containsSignature(sig) {
		return VerificationFail("The given signature is not one of the signatures of this COSE_Sign message!")
	}
	return m.verifierFor(sig, o, o.ExternalAAD, o.AlsoUnderstood)(key)
}

// VerifyWithCertificateChain verifies one signature of this COSE_Sign message using its x5chain.
func (m *Sign) VerifyWithCertificateChain(sig *Signature, trustAnchors []*X509Certificate, verifyOpts VerifyOptions, chainOpts ChainValidationOptions) CertificateChainVerification {
	if !m.containsSignature(sig) {
		return CertificateChainVerification{
			Verified: false,
			Reason:   "The given signature is not one of the signatures of this COSE_Sign message!",
		}
	}
	return verifyCertifiedSigner(
		sig.ProtectedHeader,
		sig.UnprotectedHeader,
		trustAnchors,
		verifyOpts,
		chainOpts,
		"This signature of a COSE_Sign message",
		func(key *Key, understood []mcbor.Value) Verification {
			return m.verifierFor(sig, verifyOpts, verifyOpts.ExternalAAD, understood)(key)
		},
	)
}

func (m *Sign) checkPairs(keys []*Key, o VerifyOptions) error {
	maxPairs := o.maxPairs()
	if maxPairs < 0 {
		return newError("The number of signature and key pairs exceeds MaxVerificationPairs!")
	}
	if len(m.Signatures) > 0 && len(keys) > maxPairs/len(m.Signatures) {
		return newError("The number of signature and key pairs exceeds MaxVerificationPairs!")
	}
	if len(m.Signatures)*len(keys) > maxPairs {
		return newError("The number of signature and key pairs exceeds MaxVerificationPairs!")
	}
	return nil
}

// VerifySignatures checks every signature against every key, returning full results.
func (m *Sign) VerifySignatures(keys []*Key, opts ...VerifyOptions) ([]SignatureVerification, error) {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return m.VerifySignaturesWithAAD(keys, o, func(*Signature, int) []byte { return o.ExternalAAD })
}

// VerifySignaturesWithAAD checks every signature against every key with per-signature AAD.
func (m *Sign) VerifySignaturesWithAAD(keys []*Key, o VerifyOptions, aadFor func(*Signature, int) []byte) ([]SignatureVerification, error) {
	if err := m.checkPairs(keys, o); err != nil {
		return nil, err
	}
	rows := make([]SignatureVerification, len(m.Signatures))
	for si, sig := range m.Signatures {
		aad := aadFor(sig, si)
		verifyKey := m.verifierFor(sig, o, aad, o.AlsoUnderstood)
		results := make([]KeyVerification, len(keys))
		for ki, key := range keys {
			outcome := verifyKey(key)
			results[ki] = KeyVerification{
				KeyIndex: ki,
				Verified: outcome.Verified,
				Reason:   outcome.Reason,
			}
		}
		rows[si] = SignatureVerification{SignatureIndex: si, Results: results}
	}
	return rows, nil
}

// VerifyAny returns the first signature verified by key, or nil.
func (m *Sign) VerifyAny(key *Key, opts ...VerifyOptions) *Signature {
	for _, sig := range m.Signatures {
		if m.Verify(sig, key, opts...).Verified {
			return sig
		}
	}
	return nil
}

// VerifyThreshold requires at least threshold distinct public keys to verify distinct signatures.
func (m *Sign) VerifyThreshold(keys []*Key, threshold int, opts ...VerifyOptions) Verification {
	var o VerifyOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if threshold <= 0 {
		return VerificationFail("The signature threshold must be at least 1!")
	}
	if threshold > len(keys) || threshold > len(m.Signatures) {
		return VerificationFail("The signature threshold exceeds the available keys or signatures!")
	}
	if err := m.checkPairs(keys, o); err != nil {
		return VerificationFail(err.Error())
	}

	type candidateGroup struct {
		tp      string
		aliases []*Key
	}
	groupIdx := make(map[string]int)
	var candidates []candidateGroup
	for _, k := range keys {
		if k == nil || k.KeyType == KeyTypeSymmetric {
			continue
		}
		tpBytes, err := k.Thumbprint(DigestSHA256)
		if err != nil {
			continue
		}
		tp := string(tpBytes)
		if idx, ok := groupIdx[tp]; ok {
			candidates[idx].aliases = append(candidates[idx].aliases, k)
		} else {
			groupIdx[tp] = len(candidates)
			candidates = append(candidates, candidateGroup{tp: tp, aliases: []*Key{k}})
		}
	}
	if threshold > len(candidates) {
		return VerificationFail("Too few distinct public keys for the signature threshold!")
	}

	countedKeys := make(map[string]bool)
	countedSigs := make(map[string]bool)

	for _, sig := range m.Signatures {
		sigKey := string(sig.Signature)
		if countedSigs[sigKey] {
			continue
		}
		verifyKey := m.verifierFor(sig, o, o.ExternalAAD, o.AlsoUnderstood)
		for _, cand := range candidates {
			if countedKeys[cand.tp] {
				continue
			}
			matched := false
			for _, alias := range cand.aliases {
				if verifyKey(alias).Verified {
					matched = true
					break
				}
			}
			if matched {
				countedKeys[cand.tp] = true
				countedSigs[sigKey] = true
				if len(countedKeys) == threshold {
					return VerificationOK()
				}
				break
			}
		}
	}
	return VerificationFail(fmt.Sprintf("Only %d distinct signers verified, need %d!", len(countedKeys), threshold))
}

// VerifyAll requires exactly one valid signature per supplied public key.
func (m *Sign) VerifyAll(keys []*Key, opts ...VerifyOptions) Verification {
	if len(keys) != len(m.Signatures) {
		return VerificationFail("Expected exactly one signature per supplied key!")
	}
	return m.VerifyThreshold(keys, len(keys), opts...)
}

// ParseSignBytes parses CBOR bytes as a COSE_Sign message.
func ParseSignBytes(input []byte, limits ...ParseLimits) (*Sign, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseSignChecked(v, lim)
}

// ParseSignCBOR parses a CBOR value as a COSE_Sign message.
func ParseSignCBOR(v mcbor.Value, limits ...ParseLimits) (*Sign, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseSignChecked(v, lim)
}

func parseSignChecked(v mcbor.Value, lim ParseLimits) (*Sign, error) {
	isTagged := false
	msg := v
	if v.Kind == mcbor.KindTag {
		if v.TagNumber != TagSign || v.TagInner == nil {
			return nil, newErrorf("A COSE_Sign message must be tagged with CBOR tag %d, got %d!", TagSign, v.TagNumber)
		}
		isTagged = true
		msg = *v.TagInner
	}
	if msg.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_Sign message must be a CBOR array, got %s!", cborTypeName(msg))
	}
	if len(msg.ArrayVal) != 4 {
		return nil, newErrorf("A COSE_Sign message must have 4 elements, got %d!", len(msg.ArrayVal))
	}
	protBytes, ok := cborAsBytes(msg.ArrayVal[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Sign must be a byte string!")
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
		return nil, newError("The payload of COSE_Sign must be a byte string or null!")
	}
	if msg.ArrayVal[3].Kind != mcbor.KindArray {
		return nil, newError("The signatures of COSE_Sign must be a CBOR array!")
	}
	sigItems := msg.ArrayVal[3].ArrayVal
	if len(sigItems) > lim.MaxSignatures {
		return nil, newErrorf("COSE signature count limit exceeded (maximum %d)!", lim.MaxSignatures)
	}
	sigs := make([]*Signature, len(sigItems))
	for i, item := range sigItems {
		s, err := ParseSignatureCBOR(item)
		if err != nil {
			return nil, err
		}
		sigs[i] = s
	}
	return NewSign(protBytes, &unprot, payload, sigs, isTagged)
}

// ToCBOR converts the Sign message to its CBOR value.
func (m *Sign) ToCBOR() mcbor.Value {
	prot := m.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	payloadVal := mcbor.NullValue()
	if m.Payload != nil {
		payloadVal = mcbor.BytesValue(m.Payload)
	}
	sigs := make([]mcbor.Value, len(m.Signatures))
	for i, s := range m.Signatures {
		sigs[i] = s.ToCBOR()
	}
	arr := mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		m.UnprotectedHeader.ToCBOR(),
		payloadVal,
		mcbor.ArrayValue(sigs),
	})
	if m.IsTagged {
		return mcbor.TagValue(TagSign, arr)
	}
	return arr
}

// ToBytes encodes the Sign message to CBOR bytes.
func (m *Sign) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}
