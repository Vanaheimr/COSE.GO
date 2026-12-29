// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// RecipientOptions configures direct and AES Key Wrap recipients.
type RecipientOptions struct {
	KeyIdentifier     []byte
	OmitKeyIdentifier bool
	Recipients        []*Recipient
}

// ECDHRecipientOptions configures ECDH-ES direct and ECDH-ES + AES-KW recipients.
type ECDHRecipientOptions struct {
	KeyIdentifier         []byte
	OmitKeyIdentifier     bool
	Recipients            []*Recipient
	Salt                  []byte
	PartyU                *PartyInfo
	PartyV                *PartyInfo
	CertificateThumbprint *CertificateHash
}

// AgreedRecipient holds both the COSE_recipient and the derived symmetric content key.
type AgreedRecipient struct {
	Recipient  *Recipient
	ContentKey *Key
}

// Recipient represents a COSE_recipient (RFC 9052 §5.1).
type Recipient struct {
	ProtectedHeaderBytes []byte
	ProtectedHeader      Headers
	UnprotectedHeader    Headers
	Ciphertext           []byte
	Recipients           []*Recipient
}

// NewRecipient constructs a Recipient, parsing its protected header bytes.
func NewRecipient(protectedBytes []byte, unprotected *Headers, ciphertext []byte, recipients []*Recipient) (*Recipient, error) {
	prot, err := ParseProtectedHeaders(protectedBytes)
	if err != nil {
		return nil, err
	}
	unprot := EmptyHeaders()
	if unprotected != nil {
		unprot = *unprotected
	}
	ct := bytes.Clone(ciphertext)
	if ct == nil {
		ct = []byte{}
	}
	recs := make([]*Recipient, len(recipients))
	copy(recs, recipients)
	return &Recipient{
		ProtectedHeaderBytes: bytes.Clone(protectedBytes),
		ProtectedHeader:      prot,
		UnprotectedHeader:    unprot,
		Ciphertext:           ct,
		Recipients:           recs,
	}, nil
}

// Algorithm returns the recipient's alg header from protected or unprotected headers.
func (r *Recipient) Algorithm() (Algorithm, bool) {
	if alg, ok := r.ProtectedHeader.Algorithm(); ok {
		return alg, true
	}
	return r.UnprotectedHeader.Algorithm()
}

// KeyIdentifier returns the recipient's kid header from protected or unprotected headers.
func (r *Recipient) KeyIdentifier() ([]byte, bool) {
	if kid, ok := r.ProtectedHeader.KeyIdentifier(); ok {
		return kid, true
	}
	return r.UnprotectedHeader.KeyIdentifier()
}

// CertificateThumbprint returns the recipient's x5t (label 34), if present.
func (r *Recipient) CertificateThumbprint() (*CertificateHash, error) {
	v, ok := r.parameter(HeaderX5T)
	if !ok {
		return nil, nil
	}
	return ParseCertificateHashCBOR(v)
}

// IsFor reports whether this recipient matches cert's x5t (or has no x5t).
func (r *Recipient) IsFor(cert *X509Certificate) bool {
	tp, err := r.CertificateThumbprint()
	if err != nil {
		return false
	}
	if tp == nil {
		return true
	}
	return tp.Matches(cert).Verified
}

// DirectRecipient builds a direct COSE_recipient (RFC 9053 §6.1.1).
func DirectRecipient(key *Key, opts ...RecipientOptions) (*Recipient, error) {
	var o RecipientOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if err := requireSymmetric(key, "A direct recipient"); err != nil {
		return nil, err
	}
	kid := key.KeyIdentifier
	if o.OmitKeyIdentifier {
		kid = nil
	} else if o.KeyIdentifier != nil {
		kid = o.KeyIdentifier
	}
	unprot, err := recipientHeadersFor(AlgDirect, kid)
	if err != nil {
		return nil, err
	}
	return NewRecipient(nil, &unprot, nil, o.Recipients)
}

// KeyWrapRecipient builds an AES Key Wrap recipient (A128KW, A192KW, or A256KW).
func KeyWrapRecipient(contentKey []byte, kekKey *Key, opts ...RecipientOptions) (*Recipient, error) {
	var o RecipientOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if err := requireSymmetric(kekKey, "A key-wrap recipient"); err != nil {
		return nil, err
	}
	kek, err := kekKey.privateKeyBytes()
	if err != nil {
		return nil, err
	}
	alg, err := KeyWrapAlgorithmFor(len(kek))
	if err != nil {
		return nil, err
	}
	if err := kekKey.requireAlgorithm(alg); err != nil {
		return nil, err
	}
	if err := kekKey.requireOperation(KeyOpWrapKey, KeyOpEncrypt); err != nil {
		return nil, err
	}
	kid := kekKey.KeyIdentifier
	if o.OmitKeyIdentifier {
		kid = nil
	} else if o.KeyIdentifier != nil {
		kid = o.KeyIdentifier
	}
	wrapped, err := aesKeyWrap(kek, contentKey)
	if err != nil {
		return nil, err
	}
	unprot, err := recipientHeadersFor(alg, kid)
	if err != nil {
		return nil, err
	}
	return NewRecipient(nil, &unprot, wrapped, o.Recipients)
}

// ECDHDirectRecipient builds an ECDH-ES + HKDF-256/512 recipient and returns the derived content key.
func ECDHDirectRecipient(recipientKey, ephemeralKey *Key, contentAlg, ecdhAlg Algorithm, opts ...ECDHRecipientOptions) (*AgreedRecipient, error) {
	var o ECDHRecipientOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if ecdhAlg.Family() != FamilyECDHDirect {
		return nil, newErrorf("The COSE algorithm '%s' is not a direct ECDH key agreement algorithm!", ecdhAlg.Name())
	}
	keyLen, err := contentKeySizeOf(contentAlg)
	if err != nil {
		return nil, err
	}
	protBytes, err := protectedForAlg(ecdhAlg)
	if err != nil {
		return nil, err
	}
	secret, err := agreeECDH(ephemeralKey, recipientKey, ecdhAlg)
	if err != nil {
		return nil, err
	}
	ctx, err := EncodeKDFContext(KDFContextParts{
		AlgorithmID:    contentAlg.ID(),
		KeyLengthBytes: keyLen,
		ProtectedBytes: protBytes,
		PartyU:         o.PartyU,
		PartyV:         o.PartyV,
	})
	if err != nil {
		return nil, err
	}
	h, ok := ecdhAlg.Hash()
	if !ok {
		return nil, newErrorf("The COSE algorithm '%s' names no HKDF hash!", ecdhAlg.Name())
	}
	derived, err := hkdfDerive(h, secret, o.Salt, ctx, keyLen)
	if err != nil {
		return nil, err
	}
	unprot, err := ecdhHeadersFor(ephemeralKey, o, recipientKey)
	if err != nil {
		return nil, err
	}
	rec, err := NewRecipient(protBytes, &unprot, nil, o.Recipients)
	if err != nil {
		return nil, err
	}
	ca := contentAlg
	ck, err := NewSymmetricKey(derived, KeyParts{Algorithm: &ca})
	if err != nil {
		return nil, err
	}
	return &AgreedRecipient{Recipient: rec, ContentKey: ck}, nil
}

// ECDHKeyWrapRecipient builds an ECDH-ES + A128KW/A192KW/A256KW recipient.
func ECDHKeyWrapRecipient(contentKey []byte, recipientKey, ephemeralKey *Key, ecdhAlg Algorithm, opts ...ECDHRecipientOptions) (*Recipient, error) {
	var o ECDHRecipientOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if ecdhAlg.Family() != FamilyECDHKeyWrap {
		return nil, newErrorf("The COSE algorithm '%s' is not an ECDH key agreement with key wrap!", ecdhAlg.Name())
	}
	kekLen, ok := ecdhAlg.KeySize()
	if !ok {
		return nil, newErrorf("Algorithm '%s' has no KEK size!", ecdhAlg.Name())
	}
	kwAlg, err := KeyWrapAlgorithmFor(kekLen)
	if err != nil {
		return nil, err
	}
	protBytes, err := protectedForAlg(ecdhAlg)
	if err != nil {
		return nil, err
	}
	secret, err := agreeECDH(ephemeralKey, recipientKey, ecdhAlg)
	if err != nil {
		return nil, err
	}
	ctx, err := EncodeKDFContext(KDFContextParts{
		AlgorithmID:    kwAlg.ID(),
		KeyLengthBytes: kekLen,
		ProtectedBytes: protBytes,
		PartyU:         o.PartyU,
		PartyV:         o.PartyV,
	})
	if err != nil {
		return nil, err
	}
	h, ok := ecdhAlg.Hash()
	if !ok {
		return nil, newErrorf("The COSE algorithm '%s' names no HKDF hash!", ecdhAlg.Name())
	}
	kek, err := hkdfDerive(h, secret, o.Salt, ctx, kekLen)
	if err != nil {
		return nil, err
	}
	wrapped, err := aesKeyWrap(kek, contentKey)
	if err != nil {
		return nil, err
	}
	unprot, err := ecdhHeadersFor(ephemeralKey, o, recipientKey)
	if err != nil {
		return nil, err
	}
	return NewRecipient(protBytes, &unprot, wrapped, o.Recipients)
}

// ContentKey attempts to recover the content key for key, returning nil if not applicable.
func (r *Recipient) ContentKey(key *Key, contentAlg *Algorithm) []byte {
	if key == nil {
		return nil
	}
	alg, ok := r.Algorithm()
	if !ok {
		return nil
	}
	if !r.ProtectedHeader.PermitsAlgorithm(alg) || !r.UnprotectedHeader.PermitsAlgorithm(alg) {
		return nil
	}
	if alg.Family() == FamilyECDHDirect || alg.Family() == FamilyECDHKeyWrap {
		return r.agreedContentKey(alg, key, contentAlg)
	}
	if key.KeyType != KeyTypeSymmetric {
		return nil
	}
	switch alg.Family() {
	case FamilyDirect:
		if len(r.ProtectedHeaderBytes) != 0 || len(r.Ciphertext) != 0 {
			return nil
		}
		content := contentAlg
		if content == nil {
			content = key.Algorithm
		}
		if content != nil {
			if err := key.requireAlgorithm(*content); err != nil {
				return nil
			}
			switch content.Family() {
			case FamilyHMAC:
				if err := key.requireOperation(KeyOpMACVerify); err != nil {
					return nil
				}
			case FamilyAESGCM, FamilyChaCha20Poly1305:
				if err := key.requireOperation(KeyOpDecrypt, KeyOpUnwrapKey); err != nil {
					return nil
				}
			default:
				return nil
			}
		} else if key.KeyOperations != nil {
			return nil
		}
		b, err := key.privateKeyBytes()
		if err != nil {
			return nil
		}
		return b
	case FamilyKeyWrap:
		ks, ok := alg.KeySize()
		if !ok || len(key.K) != ks {
			return nil
		}
		if err := key.requireAlgorithm(alg); err != nil {
			return nil
		}
		if err := key.requireOperation(KeyOpUnwrapKey, KeyOpDecrypt); err != nil {
			return nil
		}
		kek, err := key.privateKeyBytes()
		if err != nil {
			return nil
		}
		unwrapped, ok := aesKeyUnwrap(kek, r.Ciphertext)
		if !ok {
			return nil
		}
		return unwrapped
	default:
		return nil
	}
}

func (r *Recipient) agreedContentKey(alg Algorithm, key *Key, contentAlg *Algorithm) []byte {
	if (key.KeyType != KeyTypeEC2 && key.KeyType != KeyTypeOKP) || len(key.D) == 0 {
		return nil
	}
	ephVal, ok := r.parameter(HeaderEphemeralKey)
	if !ok {
		return nil
	}
	ephemeral, err := ParseKeyCBOR(ephVal)
	if err != nil {
		return nil
	}
	if ephemeral.KeyType != key.KeyType || ephemeral.CurveID == nil || key.CurveID == nil || *ephemeral.CurveID != *key.CurveID {
		return nil
	}
	secret, err := agreeECDH(key, ephemeral, alg)
	if err != nil {
		return nil
	}
	salt, err := r.bytesParameter(HeaderSalt)
	if err != nil {
		return nil
	}
	partyU, err := r.partyInfo(HeaderPartyUIdentity, HeaderPartyUNonce, HeaderPartyUOther)
	if err != nil {
		return nil
	}
	partyV, err := r.partyInfo(HeaderPartyVIdentity, HeaderPartyVNonce, HeaderPartyVOther)
	if err != nil {
		return nil
	}
	h, ok := alg.Hash()
	if !ok {
		return nil
	}

	if alg.Family() == FamilyECDHDirect {
		if contentAlg == nil || len(r.Ciphertext) != 0 {
			return nil
		}
		keyLen, err := contentKeySizeOf(*contentAlg)
		if err != nil {
			return nil
		}
		ctx, err := EncodeKDFContext(KDFContextParts{
			AlgorithmID:    contentAlg.ID(),
			KeyLengthBytes: keyLen,
			ProtectedBytes: r.ProtectedHeaderBytes,
			PartyU:         &partyU,
			PartyV:         &partyV,
		})
		if err != nil {
			return nil
		}
		derived, err := hkdfDerive(h, secret, salt, ctx, keyLen)
		if err != nil {
			return nil
		}
		return derived
	}

	kekLen, ok := alg.KeySize()
	if !ok {
		return nil
	}
	kwAlg, err := KeyWrapAlgorithmFor(kekLen)
	if err != nil {
		return nil
	}
	ctx, err := EncodeKDFContext(KDFContextParts{
		AlgorithmID:    kwAlg.ID(),
		KeyLengthBytes: kekLen,
		ProtectedBytes: r.ProtectedHeaderBytes,
		PartyU:         &partyU,
		PartyV:         &partyV,
	})
	if err != nil {
		return nil
	}
	kek, err := hkdfDerive(h, secret, salt, ctx, kekLen)
	if err != nil {
		return nil
	}
	unwrapped, ok := aesKeyUnwrap(kek, r.Ciphertext)
	if !ok {
		return nil
	}
	return unwrapped
}

func (r *Recipient) parameter(id int64) (mcbor.Value, bool) {
	if v, ok := r.ProtectedHeader.GetInt(id); ok {
		return v, true
	}
	return r.UnprotectedHeader.GetInt(id)
}

func (r *Recipient) bytesParameter(id int64) ([]byte, error) {
	v, ok := r.parameter(id)
	if !ok {
		return nil, nil
	}
	b, ok := cborAsBytes(v)
	if !ok {
		return nil, newError("An ECDH header parameter must be a byte string!")
	}
	return bytes.Clone(b), nil
}

func (r *Recipient) partyInfo(idLbl, nonceLbl, otherLbl int64) (PartyInfo, error) {
	var nonce *PartyNonce
	if v, ok := r.parameter(nonceLbl); ok {
		switch v.Kind {
		case mcbor.KindBytes:
			nonce = &PartyNonce{Bytes: bytes.Clone(v.BytesVal)}
		case mcbor.KindInt:
			n, ok := cborAsInt64(v)
			if !ok {
				return PartyInfo{}, newError("Party nonce integer out of range!")
			}
			nonce = &PartyNonce{IsInt: true, Int: n}
		default:
			return PartyInfo{}, newError("A party nonce must be a byte string or an integer!")
		}
	}
	id, err := r.bytesParameter(idLbl)
	if err != nil {
		return PartyInfo{}, err
	}
	other, err := r.bytesParameter(otherLbl)
	if err != nil {
		return PartyInfo{}, err
	}
	return PartyInfo{Identity: id, Nonce: nonce, Other: other}, nil
}

// ToCBOR converts the Recipient to a 3- or 4-element CBOR array.
func (r *Recipient) ToCBOR() mcbor.Value {
	prot := r.ProtectedHeaderBytes
	if prot == nil {
		prot = []byte{}
	}
	ct := r.Ciphertext
	if ct == nil {
		ct = []byte{}
	}
	items := []mcbor.Value{
		mcbor.BytesValue(prot),
		r.UnprotectedHeader.ToCBOR(),
		mcbor.BytesValue(ct),
	}
	if len(r.Recipients) > 0 {
		sub := make([]mcbor.Value, len(r.Recipients))
		for i, child := range r.Recipients {
			sub[i] = child.ToCBOR()
		}
		items = append(items, mcbor.ArrayValue(sub))
	}
	return mcbor.ArrayValue(items)
}

// ToBytes encodes the Recipient as CBOR bytes.
func (r *Recipient) ToBytes() ([]byte, error) {
	return encodePreserve(r.ToCBOR())
}

func parseRecipients(items []mcbor.Value, lim ParseLimits) ([]*Recipient, error) {
	count := 0
	return parseRecipientLevel(items, 1, lim, &count)
}

func parseRecipientLevel(items []mcbor.Value, depth int, lim ParseLimits, count *int) ([]*Recipient, error) {
	if depth > lim.MaxRecipientDepth {
		return nil, newErrorf("COSE recipient depth limit exceeded (maximum %d)!", lim.MaxRecipientDepth)
	}
	*count += len(items)
	if *count > lim.MaxRecipients {
		return nil, newErrorf("COSE recipient count limit exceeded (maximum %d)!", lim.MaxRecipients)
	}
	out := make([]*Recipient, 0, len(items))
	for _, val := range items {
		if val.Kind != mcbor.KindArray {
			return nil, newErrorf("A COSE_recipient must be a CBOR array, got %s!", cborTypeName(val))
		}
		elems := val.ArrayVal
		if len(elems) != 3 && len(elems) != 4 {
			return nil, newErrorf("A COSE_recipient must have 3 or 4 elements, got %d!", len(elems))
		}
		protBytes, ok := cborAsBytes(elems[0])
		if !ok {
			return nil, newError("The protected header bucket of COSE_recipient must be a byte string!")
		}
		unprot, err := ParseHeaders(elems[1])
		if err != nil {
			return nil, err
		}
		var ct []byte
		switch elems[2].Kind {
		case mcbor.KindBytes:
			ct = elems[2].BytesVal
		case mcbor.KindNull:
			ct = []byte{}
		default:
			return nil, newError("The ciphertext of COSE_recipient must be a byte string or null!")
		}
		var nested []*Recipient
		if len(elems) == 4 {
			if elems[3].Kind != mcbor.KindArray || len(elems[3].ArrayVal) == 0 {
				return nil, newError("Nested recipients of COSE_recipient must be a non-empty array!")
			}
			nested, err = parseRecipientLevel(elems[3].ArrayVal, depth+1, lim, count)
			if err != nil {
				return nil, err
			}
		}
		rec, err := NewRecipient(protBytes, &unprot, ct, nested)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// KeyWrapAlgorithmFor returns A128KW, A192KW, or A256KW for a 16-, 24-, or 32-byte KEK.
func KeyWrapAlgorithmFor(keySize int) (Algorithm, error) {
	switch keySize {
	case 16:
		return AlgA128KW, nil
	case 24:
		return AlgA192KW, nil
	case 32:
		return AlgA256KW, nil
	default:
		return 0, newErrorf("AES key wrap needs a 16, 24, or 32-byte KEK, got %d!", keySize)
	}
}

func requireRecipientsCompatible(recipients []*Recipient, what string) error {
	if len(recipients) > 1 {
		for _, r := range recipients {
			if alg, ok := r.Algorithm(); ok && alg.Family() == FamilyECDHDirect {
				return newErrorf("%s with a direct ECDH key agreement recipient may have only that one recipient!", what)
			}
		}
	}
	return nil
}

func requireSymmetric(key *Key, what string) error {
	if key == nil || key.KeyType != KeyTypeSymmetric {
		if key == nil {
			return newErrorf("%s needs a Symmetric COSE key!", what)
		}
		return newErrorf("%s needs a Symmetric COSE key, got key type %d!", what, key.KeyType)
	}
	return nil
}

func recipientHeadersFor(alg Algorithm, kid []byte) (Headers, error) {
	params := []HeaderParam{{Label: IntLabel(HeaderAlgorithm), Value: alg.ToCBOR()}}
	if kid != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderKeyIdentifier), Value: mcbor.BytesValue(kid)})
	}
	return NewHeaders(params)
}

func agreeECDH(privKey, pubKey *Key, alg Algorithm) ([]byte, error) {
	if privKey == nil || pubKey == nil {
		return nil, newError("ECDH keys must not be nil!")
	}
	if err := privKey.requireAlgorithm(alg); err != nil {
		return nil, err
	}
	if err := pubKey.requireAlgorithm(alg); err != nil {
		return nil, err
	}
	if err := privKey.requireOperation(KeyOpDeriveKey, KeyOpDeriveBits); err != nil {
		return nil, err
	}
	if pubKey.KeyOperations != nil {
		if pubKey.KeyOperations.Kind != mcbor.KindArray || len(pubKey.KeyOperations.ArrayVal) != 0 {
			return nil, newError("ECDH requires empty or absent key_ops on the public key!")
		}
	}
	curve, err := requireAgreementCurve(privKey, "The private key")
	if err != nil {
		return nil, err
	}
	pubCurve, err := requireAgreementCurve(pubKey, "The public key")
	if err != nil {
		return nil, err
	}
	if pubCurve != curve {
		return nil, newErrorf("ECDH needs both keys on the same curve, got '%s' and '%s'!", curve.Name(), pubCurve.Name())
	}
	privBytes, err := privKey.privateKeyBytes()
	if err != nil {
		return nil, newError("ECDH needs the private half of the key!")
	}
	pubBytes, err := pubKey.publicKeyBytes()
	if err != nil {
		return nil, err
	}
	return ecdhSharedSecret(curve, privBytes, pubBytes)
}

func requireAgreementCurve(key *Key, what string) (Curve, error) {
	if key.KeyType != KeyTypeEC2 && key.KeyType != KeyTypeOKP {
		return 0, newErrorf("%s is not an EC2 or OKP key!", what)
	}
	if key.Curve == nil {
		return 0, newErrorf("%s has no recognized elliptic curve!", what)
	}
	if !key.Curve.IsECDH() {
		return 0, newErrorf("%s is on '%s', which is not a key agreement curve!", what, key.Curve.Name())
	}
	return *key.Curve, nil
}

func contentKeySizeOf(alg Algorithm) (int, error) {
	if alg.IsContentEncryption() {
		if sz, ok := alg.KeySize(); ok {
			return sz, nil
		}
	}
	if alg.Family() == FamilyHMAC {
		if h, ok := alg.Hash(); ok {
			return h.OutputLen(), nil
		}
	}
	return 0, newErrorf("The COSE algorithm '%s' is not a content algorithm a key can be agreed for!", alg.Name())
}

func protectedForAlg(alg Algorithm) ([]byte, error) {
	h, err := NewHeaders([]HeaderParam{{Label: IntLabel(HeaderAlgorithm), Value: alg.ToCBOR()}})
	if err != nil {
		return nil, err
	}
	return h.ToProtectedBytes()
}

func ecdhHeadersFor(ephemeralKey *Key, o ECDHRecipientOptions, recipientKey *Key) (Headers, error) {
	ephCBOR, err := ephemeralPublicKeyCBOR(ephemeralKey)
	if err != nil {
		return Headers{}, err
	}
	params := []HeaderParam{{Label: IntLabel(HeaderEphemeralKey), Value: ephCBOR}}
	if o.Salt != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderSalt), Value: mcbor.BytesValue(o.Salt)})
	}
	if o.PartyU != nil {
		params = appendPartyHeaders(params, *o.PartyU, HeaderPartyUIdentity, HeaderPartyUNonce, HeaderPartyUOther)
	}
	if o.PartyV != nil {
		params = appendPartyHeaders(params, *o.PartyV, HeaderPartyVIdentity, HeaderPartyVNonce, HeaderPartyVOther)
	}
	kid := recipientKey.KeyIdentifier
	if o.OmitKeyIdentifier {
		kid = nil
	} else if o.KeyIdentifier != nil {
		kid = o.KeyIdentifier
	}
	if kid != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderKeyIdentifier), Value: mcbor.BytesValue(kid)})
	}
	if o.CertificateThumbprint != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderX5T), Value: o.CertificateThumbprint.ToCBOR()})
	}
	return NewHeaders(params)
}

func appendPartyHeaders(params []HeaderParam, party PartyInfo, idLbl, nonceLbl, otherLbl int64) []HeaderParam {
	if party.Identity != nil {
		params = append(params, HeaderParam{Label: IntLabel(idLbl), Value: mcbor.BytesValue(party.Identity)})
	}
	if party.Nonce != nil {
		if party.Nonce.IsInt {
			params = append(params, HeaderParam{Label: IntLabel(nonceLbl), Value: mcbor.Int64Value(party.Nonce.Int)})
		} else {
			params = append(params, HeaderParam{Label: IntLabel(nonceLbl), Value: mcbor.BytesValue(party.Nonce.Bytes)})
		}
	}
	if party.Other != nil {
		params = append(params, HeaderParam{Label: IntLabel(otherLbl), Value: mcbor.BytesValue(party.Other)})
	}
	return params
}

func ephemeralPublicKeyCBOR(key *Key) (mcbor.Value, error) {
	curve, err := requireAgreementCurve(key, "The ephemeral key")
	if err != nil {
		return mcbor.Value{}, err
	}
	pubBytes, err := key.publicKeyBytes()
	if err != nil {
		return mcbor.Value{}, err
	}
	if key.KeyType == KeyTypeOKP {
		return mcbor.MapValue([]mcbor.MapEntry{
			{Key: mcbor.Int64Value(1), Value: mcbor.Int64Value(KeyTypeOKP)},
			{Key: mcbor.Int64Value(-1), Value: mcbor.Int64Value(curve.ID())},
			{Key: mcbor.Int64Value(-2), Value: mcbor.BytesValue(pubBytes)},
		}), nil
	}
	fs := curve.FieldSize()
	return mcbor.MapValue([]mcbor.MapEntry{
		{Key: mcbor.Int64Value(1), Value: mcbor.Int64Value(KeyTypeEC2)},
		{Key: mcbor.Int64Value(-1), Value: mcbor.Int64Value(curve.ID())},
		{Key: mcbor.Int64Value(-2), Value: mcbor.BytesValue(pubBytes[1 : 1+fs])},
		{Key: mcbor.Int64Value(-3), Value: mcbor.BytesValue(pubBytes[1+fs:])},
	}), nil
}
