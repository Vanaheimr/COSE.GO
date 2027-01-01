// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// HeaderParam is one label-value entry in a COSE header bucket.
type HeaderParam struct {
	Label mcbor.Value
	Value mcbor.Value
}

// Headers represents an immutable bucket of COSE header parameters (RFC 9052 §3).
type Headers struct {
	params []HeaderParam
}

// EmptyHeaders returns an empty COSE header bucket.
func EmptyHeaders() Headers {
	return Headers{}
}

// NewHeaders constructs a header bucket, rejecting duplicate labels.
func NewHeaders(params []HeaderParam) (Headers, error) {
	for i := range params {
		k := params[i].Label
		if k.Kind != mcbor.KindInt && k.Kind != mcbor.KindText {
			continue
		}
		for j := 0; j < i; j++ {
			if SameLabel(params[j].Label, k) {
				return Headers{}, newErrorf("The COSE header parameter '%s' was given more than once!", HeaderLabelName(k))
			}
		}
	}
	copied := make([]HeaderParam, len(params))
	copy(copied, params)
	return Headers{params: copied}, nil
}

// CreateHeaders builds a header bucket with an optional algorithm and/or key identifier.
func CreateHeaders(alg *Algorithm, kid []byte) Headers {
	var params []HeaderParam
	if alg != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderAlgorithm), Value: alg.ToCBOR()})
	}
	if kid != nil {
		params = append(params, HeaderParam{Label: IntLabel(HeaderKeyIdentifier), Value: mcbor.BytesValue(kid)})
	}
	return Headers{params: params}
}

// ParseHeaders parses a CBOR map into a Headers bucket.
func ParseHeaders(v mcbor.Value) (Headers, error) {
	if v.Kind != mcbor.KindMap {
		return Headers{}, newErrorf("A bucket of COSE header parameters must be a CBOR map, but was a CBOR %s!", cborTypeName(v))
	}
	params := make([]HeaderParam, len(v.MapVal))
	for i, e := range v.MapVal {
		params[i] = HeaderParam{Label: e.Key, Value: e.Value}
	}
	return NewHeaders(params)
}

// ParseProtectedHeaders parses serialized protected header bytes (empty -> empty bucket).
func ParseProtectedHeaders(raw []byte, limits ...ParseLimits) (Headers, error) {
	if len(raw) == 0 {
		return EmptyHeaders(), nil
	}
	v, err := decodeLenient(raw, resolveLimits(limits...))
	if err != nil {
		return Headers{}, err
	}
	return ParseHeaders(v)
}

// Parameters returns a defensive copy of all header parameters.
func (h Headers) Parameters() []HeaderParam {
	out := make([]HeaderParam, len(h.params))
	copy(out, h.params)
	return out
}

// Len returns the number of header parameters.
func (h Headers) Len() int { return len(h.params) }

// IsEmpty reports whether the header bucket has no parameters.
func (h Headers) IsEmpty() bool { return len(h.params) == 0 }

// Get returns the value for label, if present.
func (h Headers) Get(label mcbor.Value) (mcbor.Value, bool) {
	for _, p := range h.params {
		if SameLabel(p.Label, label) {
			return p.Value, true
		}
	}
	return mcbor.Value{}, false
}

// GetInt returns the value for an integer header label, if present.
func (h Headers) GetInt(id int64) (mcbor.Value, bool) {
	return h.Get(IntLabel(id))
}

// Has reports whether label is present.
func (h Headers) Has(label mcbor.Value) bool {
	_, ok := h.Get(label)
	return ok
}

// HasInt reports whether integer label id is present.
func (h Headers) HasInt(id int64) bool {
	_, ok := h.GetInt(id)
	return ok
}

// Set returns a new Headers with label replaced in place or appended.
func (h Headers) Set(label, value mcbor.Value) (Headers, error) {
	updated := make([]HeaderParam, 0, len(h.params)+1)
	replaced := false
	for _, p := range h.params {
		if SameLabel(p.Label, label) {
			updated = append(updated, HeaderParam{Label: label, Value: value})
			replaced = true
		} else {
			updated = append(updated, p)
		}
	}
	if !replaced {
		updated = append(updated, HeaderParam{Label: label, Value: value})
	}
	return NewHeaders(updated)
}

// Algorithm returns the registered alg (label 1) header parameter, if present.
func (h Headers) Algorithm() (Algorithm, bool) {
	v, ok := h.GetInt(HeaderAlgorithm)
	if !ok {
		return 0, false
	}
	id, ok := cborAsInt64(v)
	if !ok {
		return 0, false
	}
	return AlgorithmFromID(id)
}

// PermitsAlgorithm returns true if alg is absent or matches expected.
func (h Headers) PermitsAlgorithm(expected Algorithm) bool {
	v, ok := h.GetInt(HeaderAlgorithm)
	if !ok {
		return true
	}
	id, ok := cborAsInt64(v)
	return ok && id == expected.ID()
}

// KeyIdentifier returns the kid (label 4) header parameter as bytes, if present.
func (h Headers) KeyIdentifier() ([]byte, bool) {
	v, ok := h.GetInt(HeaderKeyIdentifier)
	if !ok || v.Kind != mcbor.KindBytes {
		return nil, false
	}
	return bytes.Clone(v.BytesVal), true
}

// ContentType returns the content type (label 3) header parameter, if present.
func (h Headers) ContentType() (mcbor.Value, bool) {
	return h.GetInt(HeaderContentType)
}

// Critical returns the crit (label 2) array items, if present and an array.
func (h Headers) Critical() ([]mcbor.Value, bool) {
	v, ok := h.GetInt(HeaderCritical)
	if !ok || v.Kind != mcbor.KindArray {
		return nil, false
	}
	return v.ArrayVal, true
}

// ToCBOR converts the header bucket into a CBOR map preserving insertion order.
func (h Headers) ToCBOR() mcbor.Value {
	entries := make([]mcbor.MapEntry, len(h.params))
	for i, p := range h.params {
		entries[i] = mcbor.MapEntry{Key: p.Label, Value: p.Value}
	}
	return mcbor.MapValue(entries)
}

// ToProtectedBytes serializes the header bucket as protected bytes (empty slice when empty).
func (h Headers) ToProtectedBytes() ([]byte, error) {
	if h.IsEmpty() {
		return []byte{}, nil
	}
	return encodePreserve(h.ToCBOR())
}

// VerifyCriticalHeaderParameters enforces RFC 9052 §3.1 `crit` rules.
func VerifyCriticalHeaderParameters(protected, unprotected Headers, alsoUnderstood []mcbor.Value) Verification {
	if unprotected.HasInt(HeaderCritical) {
		return VerificationFail(`The "crit" header parameter must be placed within the protected header bucket!`)
	}
	crit, ok := protected.Critical()
	if !ok {
		if protected.HasInt(HeaderCritical) {
			return VerificationFail(`The "crit" header parameter must be an array of header parameter labels!`)
		}
		return VerificationOK()
	}
	if len(crit) == 0 {
		return VerificationFail(`The "crit" header parameter must list at least one header parameter label!`)
	}
	for _, each := range crit {
		if !protected.Has(each) {
			return VerificationFail(fmt.Sprintf(`The "crit" header parameter lists '%s', which is not present within the protected header bucket!`, HeaderLabelName(each)))
		}
		understood := IsUnderstoodLabel(each)
		if !understood {
			for _, u := range alsoUnderstood {
				if SameLabel(u, each) {
					understood = true
					break
				}
			}
		}
		if !understood {
			return VerificationFail(fmt.Sprintf(`The "crit" header parameter demands that '%s' be understood, which this implementation does not!`, HeaderLabelName(each)))
		}
	}
	return VerificationOK()
}

// VerifyInitializationVectors enforces RFC 9052 §3.1 forbidding both IV (5) and Partial IV (6) in one layer.
func VerifyInitializationVectors(protected, unprotected Headers) Verification {
	hasIV := protected.HasInt(HeaderIV) || unprotected.HasInt(HeaderIV)
	hasPartial := protected.HasInt(HeaderPartialIV) || unprotected.HasInt(HeaderPartialIV)
	if hasIV && hasPartial {
		return VerificationFail(`The "IV" and "Partial IV" header parameters must not both be present within the same security layer!`)
	}
	return VerificationOK()
}

func resolveAlgorithm(protected, unprotected Headers, expected *Algorithm, what string) (Algorithm, string) {
	var alg Algorithm
	var hasAlg bool
	if expected != nil {
		alg = *expected
		hasAlg = true
	} else if pAlg, ok := protected.Algorithm(); ok {
		alg = pAlg
		hasAlg = true
	}
	if !hasAlg {
		if uAlg, ok := unprotected.Algorithm(); ok {
			return 0, fmt.Sprintf("%s states its algorithm '%s' within the unprotected header bucket only, where it is not covered by the signature: pass the expected algorithm explicitly in order to accept it!", what, uAlg.Name())
		}
		return 0, fmt.Sprintf("%s does not state its signature algorithm: pass the expected algorithm explicitly!", what)
	}
	if stated, ok := protected.Algorithm(); ok {
		if stated != alg {
			return 0, fmt.Sprintf("%s was signed with the algorithm '%s', but the algorithm '%s' was expected!", what, stated.Name(), alg.Name())
		}
	} else if stated, ok := unprotected.Algorithm(); ok {
		if stated != alg {
			return 0, fmt.Sprintf("%s was signed with the algorithm '%s', but the algorithm '%s' was expected!", what, stated.Name(), alg.Name())
		}
	}
	if !protected.PermitsAlgorithm(alg) || !unprotected.PermitsAlgorithm(alg) {
		return 0, fmt.Sprintf("%s has a conflicting or unsupported alg header!", what)
	}
	return alg, ""
}

func resolvePayload(carried, detached []byte, what string) ([]byte, string) {
	if carried != nil && detached != nil {
		return nil, fmt.Sprintf("%s carries its payload, therefore no detached payload must be supplied!", what)
	}
	if carried != nil {
		return carried, ""
	}
	if detached != nil {
		return detached, ""
	}
	return nil, fmt.Sprintf("The payload of %s is detached, therefore it must be supplied!", what)
}

func cborAsInt64(v mcbor.Value) (int64, bool) {
	if v.Kind != mcbor.KindInt || v.IntVal == nil || !v.IntVal.IsInt64() {
		return 0, false
	}
	return v.IntVal.Int64(), true
}

func cborAsBytes(v mcbor.Value) ([]byte, bool) {
	if v.Kind != mcbor.KindBytes {
		return nil, false
	}
	return v.BytesVal, true
}

func cborTypeName(v mcbor.Value) string {
	switch v.Kind {
	case mcbor.KindNull:
		return "null"
	case mcbor.KindUndefined:
		return "undefined"
	case mcbor.KindBool:
		return "boolean"
	case mcbor.KindInt:
		return "integer"
	case mcbor.KindFloat:
		return "float"
	case mcbor.KindBytes:
		return "byte string"
	case mcbor.KindText:
		return "text string"
	case mcbor.KindArray:
		return "array"
	case mcbor.KindMap:
		return "map"
	case mcbor.KindTag:
		return "tag"
	case mcbor.KindSimple:
		return "simple value"
	default:
		return "unknown"
	}
}
