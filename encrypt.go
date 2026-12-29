// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

const (
	// Encrypt0Context is the Enc_structure context for COSE_Encrypt0 (RFC 9052 §5.3).
	Encrypt0Context = "Encrypt0"
	// EncryptContext is the Enc_structure context for COSE_Encrypt (RFC 9052 §5.3).
	EncryptContext = "Encrypt"
)

// EncStructure encodes Enc_structure = [context, protected, external_aad] (RFC 9052 §5.3).
func EncStructure(context string, protectedBytes, externalAAD []byte) ([]byte, error) {
	if protectedBytes == nil {
		protectedBytes = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	v := mcbor.ArrayValue([]mcbor.Value{
		mcbor.TextValue(context),
		mcbor.BytesValue(protectedBytes),
		mcbor.BytesValue(externalAAD),
	})
	return encodePreserve(v)
}

// EncryptOptions configures COSE_Encrypt0 and COSE_Encrypt encryption.
type EncryptOptions struct {
	// IV is the required 12-byte AEAD nonce (never generated internally).
	IV                []byte
	KeyIdentifier     []byte
	OmitKeyIdentifier bool
	ExternalAAD       []byte
	DetachPayload     bool
	Untagged          bool
}

// DecryptOptions configures COSE_Encrypt0 and COSE_Encrypt decryption.
type DecryptOptions struct {
	ExternalAAD          []byte
	DetachedCiphertext   []byte
	ExpectedAlgorithm    *Algorithm
	AlsoUnderstood       []mcbor.Value
	RecipientCertificate *X509Certificate
}

// Decryption is the outcome of decrypting a COSE_Encrypt0 or COSE_Encrypt message.
type Decryption struct {
	Decrypted bool
	Plaintext []byte
	Reason    string
}

// Encrypt0 represents a COSE_Encrypt0 message (RFC 9052 §5.2, CBOR tag 16).
type Encrypt0 struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Ciphertext           []byte // nil means detached ciphertext
	IsTagged             bool
}

// NewEncrypt0 constructs a COSE_Encrypt0 message.
func NewEncrypt0(protectedBytes []byte, unprotected *Headers, ciphertext []byte, isTagged bool) (*Encrypt0, error) {
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	var ct []byte
	if ciphertext != nil {
		ct = bytes.Clone(ciphertext)
	}
	return &Encrypt0{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Ciphertext:           ct,
		IsTagged:             isTagged,
	}, nil
}

// Algorithm returns the alg header from protected or unprotected headers.
func (m *Encrypt0) Algorithm() (Algorithm, bool) {
	if alg, ok := m.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return m.UnprotectedHeader.Algorithm()
}

// KeyIdentifier returns the kid header from protected or unprotected headers.
func (m *Encrypt0) KeyIdentifier() ([]byte, bool) {
	if kid, ok := m.ProtectedHeader.KeyIdentifier(); ok {
		return kid, true
	}
	return m.UnprotectedHeader.KeyIdentifier()
}

// IV returns the initialization vector header, rejecting conflicting IV + Partial IV.
func (m *Encrypt0) IV() ([]byte, error) {
	return ivOf(m.ProtectedHeader, m.UnprotectedHeader)
}

// IsDetached reports whether ciphertext is detached.
func (m *Encrypt0) IsDetached() bool { return m.Ciphertext == nil }

// ToBeEncrypted encodes Enc_structure for this COSE_Encrypt0 message.
func (m *Encrypt0) ToBeEncrypted(externalAAD []byte) ([]byte, error) {
	return EncStructure(Encrypt0Context, m.ProtectedHeaderBytes, externalAAD)
}

// Encrypt0Payload encrypts plaintext into a COSE_Encrypt0 message.
func Encrypt0Payload(plaintext []byte, key *Key, opts EncryptOptions) (*Encrypt0, error) {
	alg, err := requireContentEncryption(key)
	if err != nil {
		return nil, err
	}
	kid := key.KeyIdentifier
	if opts.OmitKeyIdentifier {
		kid = nil
	} else if opts.KeyIdentifier != nil {
		kid = opts.KeyIdentifier
	}
	unprotParams := []HeaderParam{{Label: IntLabel(HeaderIV), Value: mcbor.BytesValue(opts.IV)}}
	if kid != nil {
		unprotParams = append(unprotParams, HeaderParam{Label: IntLabel(HeaderKeyIdentifier), Value: mcbor.BytesValue(kid)})
	}
	unprot, err := NewHeaders(unprotParams)
	if err != nil {
		return nil, err
	}
	prot := CreateHeaders(&alg, nil)
	return Encrypt0PayloadWithHeaders(plaintext, key, prot, &unprot, opts)
}

// Encrypt0PayloadWithHeaders encrypts plaintext into a COSE_Encrypt0 with explicit headers.
func Encrypt0PayloadWithHeaders(plaintext []byte, key *Key, protected Headers, unprotected *Headers, opts EncryptOptions) (*Encrypt0, error) {
	alg, ok := protected.Algorithm()
	if !ok {
		var err error
		alg, err = requireContentEncryption(key)
		if err != nil {
			return nil, err
		}
	}
	if !protected.PermitsAlgorithm(alg) || (unprotected != nil && !unprotected.PermitsAlgorithm(alg)) {
		return nil, newError("Conflicting or unsupported alg header!")
	}
	if err := requireUsableEncryptionKey(key, alg); err != nil {
		return nil, err
	}
	protBytes, err := protected.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	aad, err := EncStructure(Encrypt0Context, protBytes, opts.ExternalAAD)
	if err != nil {
		return nil, err
	}
	kBytes, err := key.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	ct, err := aeadEncrypt(alg, kBytes, opts.IV, plaintext, aad)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !opts.DetachPayload {
		carried = ct
	}
	return NewEncrypt0(protBytes, unprotected, carried, !opts.Untagged)
}

// Decrypt decrypts the COSE_Encrypt0 message under key.
func (m *Encrypt0) Decrypt(key *Key, opts ...DecryptOptions) Decryption {
	var o DecryptOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil || key.KeyType != KeyTypeSymmetric {
		if key == nil {
			return Decryption{Reason: "A COSE_Encrypt0 message needs a Symmetric key!"}
		}
		return Decryption{Reason: fmt.Sprintf("A COSE_Encrypt0 message needs a Symmetric key, got key type %d!", key.KeyType)}
	}
	if alg := o.ExpectedAlgorithm; alg != nil {
		if err := key.requireAlgorithm(*alg); err != nil {
			return Decryption{Reason: err.Error()}
		}
	} else if alg, ok := m.Algorithm(); ok {
		if err := key.requireAlgorithm(alg); err != nil {
			return Decryption{Reason: err.Error()}
		}
	}
	if err := key.requireOperation(KeyOpDecrypt, KeyOpUnwrapKey); err != nil {
		return Decryption{Reason: err.Error()}
	}
	kBytes, err := key.privateKeyBytes()
	if err != nil {
		return Decryption{Reason: err.Error()}
	}
	return decryptCommon(m.ProtectedHeaderBytes, m.ProtectedHeader, m.UnprotectedHeader, m.Ciphertext, kBytes, Encrypt0Context, o)
}

// ParseEncrypt0Bytes parses CBOR bytes as a COSE_Encrypt0 message.
func ParseEncrypt0Bytes(input []byte, limits ...ParseLimits) (*Encrypt0, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseEncrypt0Checked(v)
}

// ParseEncrypt0CBOR parses a CBOR value as a COSE_Encrypt0 message.
func ParseEncrypt0CBOR(v mcbor.Value, limits ...ParseLimits) (*Encrypt0, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseEncrypt0Checked(v)
}

func parseEncrypt0Checked(v mcbor.Value) (*Encrypt0, error) {
	isTagged, items, err := untagArray(v, TagEncrypt0, 3, "COSE_Encrypt0")
	if err != nil {
		return nil, err
	}
	protBytes, ok := cborAsBytes(items[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Encrypt0 must be a byte string!")
	}
	unprot, err := ParseHeaders(items[1])
	if err != nil {
		return nil, err
	}
	ct, err := ciphertextOf(items[2], "COSE_Encrypt0")
	if err != nil {
		return nil, err
	}
	return NewEncrypt0(protBytes, &unprot, ct, isTagged)
}

// ToCBOR converts Encrypt0 to its CBOR value.
func (m *Encrypt0) ToCBOR() mcbor.Value {
	prot := m.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	ctVal := mcbor.NullValue()
	if m.Ciphertext != nil {
		ctVal = mcbor.BytesValue(m.Ciphertext)
	}
	arr := mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		m.UnprotectedHeader.ToCBOR(),
		ctVal,
	})
	if m.IsTagged {
		return mcbor.TagValue(TagEncrypt0, arr)
	}
	return arr
}

// ToBytes encodes Encrypt0 as CBOR bytes.
func (m *Encrypt0) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}

// Encrypt represents a recipient-enveloped COSE_Encrypt message (RFC 9052 §5.1, CBOR tag 96).
type Encrypt struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Ciphertext           []byte
	Recipients           []*Recipient
	IsTagged             bool
}

// NewEncrypt constructs a COSE_Encrypt message requiring at least one recipient.
func NewEncrypt(protectedBytes []byte, unprotected *Headers, ciphertext []byte, recipients []*Recipient, isTagged bool) (*Encrypt, error) {
	if len(recipients) == 0 {
		return nil, newError("A COSE_Encrypt message must carry at least one recipient!")
	}
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	var ct []byte
	if ciphertext != nil {
		ct = bytes.Clone(ciphertext)
	}
	recs := make([]*Recipient, len(recipients))
	copy(recs, recipients)
	return &Encrypt{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Ciphertext:           ct,
		Recipients:           recs,
		IsTagged:             isTagged,
	}, nil
}

// Algorithm returns the alg header from protected or unprotected headers.
func (m *Encrypt) Algorithm() (Algorithm, bool) {
	if alg, ok := m.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return m.UnprotectedHeader.Algorithm()
}

// IV returns the initialization vector header.
func (m *Encrypt) IV() ([]byte, error) {
	return ivOf(m.ProtectedHeader, m.UnprotectedHeader)
}

// IsDetached reports whether ciphertext is detached.
func (m *Encrypt) IsDetached() bool { return m.Ciphertext == nil }

// ToBeEncrypted encodes Enc_structure for this COSE_Encrypt message.
func (m *Encrypt) ToBeEncrypted(externalAAD []byte) ([]byte, error) {
	return EncStructure(EncryptContext, m.ProtectedHeaderBytes, externalAAD)
}

// EncryptPayload encrypts plaintext into a COSE_Encrypt message for recipients.
func EncryptPayload(plaintext []byte, contentKey *Key, recipients []*Recipient, opts EncryptOptions) (*Encrypt, error) {
	alg, err := requireContentEncryption(contentKey)
	if err != nil {
		return nil, err
	}
	if err := requireUsableEncryptionKey(contentKey, alg); err != nil {
		return nil, err
	}
	if err := requireRecipientsCompatible(recipients, "A COSE_Encrypt message"); err != nil {
		return nil, err
	}
	prot := CreateHeaders(&alg, nil)
	protBytes, err := prot.ToProtectedBytes()
	if err != nil {
		return nil, err
	}
	unprot, err := NewHeaders([]HeaderParam{{Label: IntLabel(HeaderIV), Value: mcbor.BytesValue(opts.IV)}})
	if err != nil {
		return nil, err
	}
	aad, err := EncStructure(EncryptContext, protBytes, opts.ExternalAAD)
	if err != nil {
		return nil, err
	}
	kBytes, err := contentKey.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	ct, err := aeadEncrypt(alg, kBytes, opts.IV, plaintext, aad)
	if err != nil {
		return nil, err
	}
	var carried []byte
	if !opts.DetachPayload {
		carried = ct
	}
	return NewEncrypt(protBytes, &unprot, carried, recipients, !opts.Untagged)
}

// Decrypt decrypts the COSE_Encrypt message using key to recover a recipient's content key.
func (m *Encrypt) Decrypt(key *Key, opts ...DecryptOptions) Decryption {
	var o DecryptOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if key == nil {
		return Decryption{Reason: "Decryption key must not be nil!"}
	}
	if v := VerifyCriticalHeaderParameters(m.ProtectedHeader, m.UnprotectedHeader, o.AlsoUnderstood); !v.Verified {
		return Decryption{Reason: v.Reason}
	}
	if v := VerifyInitializationVectors(m.ProtectedHeader, m.UnprotectedHeader); !v.Verified {
		return Decryption{Reason: v.Reason}
	}
	alg, reason := resolveAlgorithm(m.ProtectedHeader, m.UnprotectedHeader, o.ExpectedAlgorithm, "This COSE_Encrypt message")
	if reason != "" {
		return Decryption{Reason: reason}
	}
	if !alg.IsContentEncryption() {
		return Decryption{Reason: fmt.Sprintf("The COSE algorithm '%s' is not a content encryption algorithm!", alg.Name())}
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
		res := decryptCommon(m.ProtectedHeaderBytes, m.ProtectedHeader, m.UnprotectedHeader, m.Ciphertext, ck, EncryptContext, o)
		if res.Decrypted {
			return res
		}
	}
	if tried == 0 {
		return Decryption{Reason: "None of the recipients of this COSE_Encrypt message yielded a content key for the given key!"}
	}
	return Decryption{Reason: "A recipient yielded a content key, and decryption failed under it!"}
}

// ParseEncryptBytes parses CBOR bytes as a COSE_Encrypt message.
func ParseEncryptBytes(input []byte, limits ...ParseLimits) (*Encrypt, error) {
	lim := resolveLimits(limits...)
	v, err := decodeLenient(input, lim)
	if err != nil {
		return nil, err
	}
	return parseEncryptChecked(v, lim)
}

// ParseEncryptCBOR parses a CBOR value as a COSE_Encrypt message.
func ParseEncryptCBOR(v mcbor.Value, limits ...ParseLimits) (*Encrypt, error) {
	lim := resolveLimits(limits...)
	if err := lim.checkCBORLimits(v); err != nil {
		return nil, err
	}
	return parseEncryptChecked(v, lim)
}

func parseEncryptChecked(v mcbor.Value, lim ParseLimits) (*Encrypt, error) {
	isTagged, items, err := untagArray(v, TagEncrypt, 4, "COSE_Encrypt")
	if err != nil {
		return nil, err
	}
	protBytes, ok := cborAsBytes(items[0])
	if !ok {
		return nil, newError("The protected header bucket of COSE_Encrypt must be a byte string!")
	}
	unprot, err := ParseHeaders(items[1])
	if err != nil {
		return nil, err
	}
	ct, err := ciphertextOf(items[2], "COSE_Encrypt")
	if err != nil {
		return nil, err
	}
	if items[3].Kind != mcbor.KindArray {
		return nil, newError("A COSE_Encrypt message must carry a non-empty array of recipients!")
	}
	recs, err := parseRecipients(items[3].ArrayVal, lim)
	if err != nil {
		return nil, err
	}
	return NewEncrypt(protBytes, &unprot, ct, recs, isTagged)
}

// ToCBOR converts Encrypt to its CBOR value.
func (m *Encrypt) ToCBOR() mcbor.Value {
	prot := m.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	ctVal := mcbor.NullValue()
	if m.Ciphertext != nil {
		ctVal = mcbor.BytesValue(m.Ciphertext)
	}
	recs := make([]mcbor.Value, len(m.Recipients))
	for i, r := range m.Recipients {
		recs[i] = r.ToCBOR()
	}
	arr := mcbor.ArrayValue([]mcbor.Value{
		mcbor.BytesValue(prot),
		m.UnprotectedHeader.ToCBOR(),
		ctVal,
		mcbor.ArrayValue(recs),
	})
	if m.IsTagged {
		return mcbor.TagValue(TagEncrypt, arr)
	}
	return arr
}

// ToBytes encodes Encrypt as CBOR bytes.
func (m *Encrypt) ToBytes() ([]byte, error) {
	return encodePreserve(m.ToCBOR())
}

func untagArray(v mcbor.Value, expectedTag uint64, expectedLen int, what string) (bool, []mcbor.Value, error) {
	isTagged := false
	msg := v
	if v.Kind == mcbor.KindTag {
		if v.TagNumber != expectedTag || v.TagInner == nil {
			return false, nil, newErrorf("A %s message must be tagged with CBOR tag %d, got %d!", what, expectedTag, v.TagNumber)
		}
		isTagged = true
		msg = *v.TagInner
	}
	if msg.Kind != mcbor.KindArray {
		return false, nil, newErrorf("A %s message must be a CBOR array, got %s!", what, cborTypeName(msg))
	}
	if len(msg.ArrayVal) != expectedLen {
		return false, nil, newErrorf("A %s message must have %d elements, got %d!", what, expectedLen, len(msg.ArrayVal))
	}
	return isTagged, msg.ArrayVal, nil
}

func ciphertextOf(v mcbor.Value, what string) ([]byte, error) {
	switch v.Kind {
	case mcbor.KindNull:
		return nil, nil
	case mcbor.KindBytes:
		return bytes.Clone(v.BytesVal), nil
	default:
		return nil, newErrorf("The ciphertext of %s must be a byte string or null!", what)
	}
}

func requireContentEncryption(key *Key) (Algorithm, error) {
	if key == nil || key.KeyType != KeyTypeSymmetric {
		return 0, newError("Content encryption requires a Symmetric COSE key!")
	}
	if key.Algorithm == nil || !key.Algorithm.IsContentEncryption() {
		return 0, newError("Content encryption key must name an AEAD content encryption algorithm!")
	}
	return *key.Algorithm, nil
}

func requireUsableEncryptionKey(key *Key, alg Algorithm) error {
	if key == nil || key.KeyType != KeyTypeSymmetric {
		return newError("Content encryption requires a Symmetric COSE key!")
	}
	if !alg.IsContentEncryption() {
		return newErrorf("The COSE algorithm '%s' is not a content encryption algorithm!", alg.Name())
	}
	if err := key.requireAlgorithm(alg); err != nil {
		return err
	}
	if err := key.requireOperation(KeyOpEncrypt, KeyOpWrapKey); err != nil {
		return err
	}
	ks, ok := alg.KeySize()
	if !ok || len(key.K) != ks {
		return newErrorf("Algorithm '%s' requires a %d-byte symmetric key, got %d!", alg.Name(), ks, len(key.K))
	}
	return nil
}

func ivOf(protected, unprotected Headers) ([]byte, error) {
	if v := VerifyInitializationVectors(protected, unprotected); !v.Verified {
		return nil, newError(v.Reason)
	}
	pIV, hasP := protected.GetInt(HeaderIV)
	uIV, hasU := unprotected.GetInt(HeaderIV)
	if hasP && hasU {
		return nil, newError(`The "IV" header parameter must not appear in both protected and unprotected headers!`)
	}
	var ivVal mcbor.Value
	if hasP {
		ivVal = pIV
	} else if hasU {
		ivVal = uIV
	} else {
		return nil, nil
	}
	b, ok := cborAsBytes(ivVal)
	if !ok {
		return nil, newError(`The "IV" header parameter must be a byte string!`)
	}
	return bytes.Clone(b), nil
}

func aeadEncrypt(alg Algorithm, key, iv, plaintext, aad []byte) ([]byte, error) {
	ks, ok := alg.KeySize()
	if !ok || len(key) != ks {
		return nil, newErrorf("Algorithm '%s' requires a %d-byte key, got %d!", alg.Name(), ks, len(key))
	}
	switch alg.Family() {
	case FamilyAESGCM:
		return aesGCMEncrypt(key, iv, plaintext, aad)
	case FamilyChaCha20Poly1305:
		return chachaPolyEncrypt(key, iv, plaintext, aad)
	default:
		return nil, newErrorf("Algorithm '%s' is not a content encryption algorithm!", alg.Name())
	}
}

func aeadDecrypt(alg Algorithm, key, iv, ciphertext, aad []byte) ([]byte, bool, error) {
	ks, ok := alg.KeySize()
	if !ok || len(key) != ks {
		return nil, false, newErrorf("Algorithm '%s' requires a %d-byte key, got %d!", alg.Name(), ks, len(key))
	}
	switch alg.Family() {
	case FamilyAESGCM:
		return aesGCMDecrypt(key, iv, ciphertext, aad)
	case FamilyChaCha20Poly1305:
		return chachaPolyDecrypt(key, iv, ciphertext, aad)
	default:
		return nil, false, newErrorf("Algorithm '%s' is not a content encryption algorithm!", alg.Name())
	}
}

func decryptCommon(
	protectedBytes []byte,
	protected, unprotected Headers,
	carriedCT, keyBytes []byte,
	context string,
	o DecryptOptions,
) Decryption {
	if v := VerifyCriticalHeaderParameters(protected, unprotected, o.AlsoUnderstood); !v.Verified {
		return Decryption{Reason: v.Reason}
	}
	if v := VerifyInitializationVectors(protected, unprotected); !v.Verified {
		return Decryption{Reason: v.Reason}
	}
	what := "This COSE_" + context + " message"
	alg, reason := resolveAlgorithm(protected, unprotected, o.ExpectedAlgorithm, what)
	if reason != "" {
		return Decryption{Reason: reason}
	}
	if !alg.IsContentEncryption() {
		return Decryption{Reason: fmt.Sprintf("The COSE algorithm '%s' is not a content encryption algorithm!", alg.Name())}
	}
	iv, err := ivOf(protected, unprotected)
	if err != nil {
		return Decryption{Reason: err.Error()}
	}
	if len(iv) != AEADNonceSize {
		return Decryption{Reason: fmt.Sprintf("A %d-byte IV is required for %s!", AEADNonceSize, alg.Name())}
	}
	ct, reason := resolvePayload(carriedCT, o.DetachedCiphertext, what)
	if reason != "" {
		return Decryption{Reason: reason}
	}
	aad, err := EncStructure(context, protectedBytes, o.ExternalAAD)
	if err != nil {
		return Decryption{Reason: err.Error()}
	}
	pt, ok, err := aeadDecrypt(alg, keyBytes, iv, ct, aad)
	if err != nil {
		return Decryption{Reason: err.Error()}
	}
	if !ok {
		return Decryption{Reason: "Authentication tag verification failed during decryption!"}
	}
	return Decryption{Decrypted: true, Plaintext: pt}
}
