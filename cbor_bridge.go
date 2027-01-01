// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"unicode/utf8"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// ParseLimits defines inclusive resource limits for parsing untrusted COSE messages.
type ParseLimits struct {
	MaxMessageBytes   int
	MaxStringBytes    int
	MaxDepth          int
	MaxItems          int
	MaxSignatures     int
	MaxRecipients     int
	MaxRecipientDepth int
}

// DefaultParseLimits returns the default specification-aligned COSE parse limits.
func DefaultParseLimits() ParseLimits {
	return ParseLimits{
		MaxMessageBytes:   32 * 1024 * 1024,
		MaxStringBytes:    16 * 1024 * 1024,
		MaxDepth:          64,
		MaxItems:          65_536,
		MaxSignatures:     64,
		MaxRecipients:     128,
		MaxRecipientDepth: 8,
	}
}

func (l ParseLimits) validate() error {
	if l.MaxDepth > 64 {
		return newError("MaxDepth cannot exceed 64 levels!")
	}
	return nil
}

func (l ParseLimits) checkMessageSize(size int) error {
	if size > l.MaxMessageBytes {
		return newErrorf("COSE message size limit exceeded (maximum %d)!", l.MaxMessageBytes)
	}
	return nil
}

func (l ParseLimits) checkStringSize(size int) error {
	if size > l.MaxStringBytes {
		return newErrorf("COSE string size limit exceeded (maximum %d)!", l.MaxStringBytes)
	}
	return nil
}

func (l ParseLimits) checkItem(depth int, items *int) error {
	if depth > l.MaxDepth {
		return newErrorf("COSE nesting depth limit exceeded (maximum %d)!", l.MaxDepth)
	}
	*items++
	if *items > l.MaxItems {
		return newErrorf("COSE item count limit exceeded (maximum %d)!", l.MaxItems)
	}
	return nil
}

func (l ParseLimits) inspect(v mcbor.Value, depth int, items *int, minimum *int) error {
	if err := l.checkItem(depth, items); err != nil {
		return err
	}
	size := 0
	switch v.Kind {
	case mcbor.KindBytes:
		size = len(v.BytesVal)
	case mcbor.KindText:
		size = len(v.TextVal)
	}
	if err := l.checkStringSize(size); err != nil {
		return err
	}
	if *minimum > math.MaxInt-1-size {
		*minimum = math.MaxInt
	} else {
		*minimum += 1 + size
	}
	if err := l.checkMessageSize(*minimum); err != nil {
		return err
	}
	switch v.Kind {
	case mcbor.KindTag:
		if v.TagInner != nil {
			if err := l.inspect(*v.TagInner, depth+1, items, minimum); err != nil {
				return err
			}
		}
	case mcbor.KindArray:
		for _, child := range v.ArrayVal {
			if err := l.inspect(child, depth+1, items, minimum); err != nil {
				return err
			}
		}
	case mcbor.KindMap:
		for _, entry := range v.MapVal {
			if err := l.inspect(entry.Key, depth+1, items, minimum); err != nil {
				return err
			}
			if err := l.inspect(entry.Value, depth+1, items, minimum); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l ParseLimits) checkCBORLimits(v mcbor.Value) error {
	if err := l.validate(); err != nil {
		return err
	}
	items := 0
	minimum := 0
	if err := l.inspect(v, 0, &items, &minimum); err != nil {
		return err
	}
	encoded, err := encodePreserve(v)
	if err != nil {
		return err
	}
	return l.checkMessageSize(len(encoded))
}

func resolveLimits(opts ...ParseLimits) ParseLimits {
	if len(opts) > 0 {
		return opts[0]
	}
	return DefaultParseLimits()
}

// EncodeDeterministic encodes a CBOR Value using RFC 8949 Section 4.2.1
// Core Deterministic Encoding.
func EncodeDeterministic(v mcbor.Value) ([]byte, error) {
	b, err := mcbor.Encode(v)
	if err != nil {
		return nil, wrapError("CBOR deterministic encode failed", err)
	}
	return b, nil
}

func encodePreserve(v mcbor.Value) ([]byte, error) {
	b, err := mcbor.EncodePreservingMapOrder(v)
	if err != nil {
		return nil, wrapError("CBOR encode failed", err)
	}
	return b, nil
}

// CanonicalizePayload rewrites a payload in RFC 8949 Core Deterministic Encoding
// if it is a single well-formed CBOR data item, or returns a copy unchanged.
func CanonicalizePayload(payload []byte) []byte {
	v, err := decodeLenient(payload, DefaultParseLimits())
	if err != nil {
		return bytes.Clone(payload)
	}
	canonical, err := EncodeDeterministic(v)
	if err != nil {
		return bytes.Clone(payload)
	}
	return canonical
}

// IsCanonicalPayload reports whether payload is a single well-formed CBOR data
// item whose deterministic encoding equals payload byte-for-byte.
func IsCanonicalPayload(payload []byte) bool {
	v, err := decodeLenient(payload, DefaultParseLimits())
	if err != nil {
		return false
	}
	canonical, err := EncodeDeterministic(v)
	if err != nil {
		return false
	}
	return bytes.Equal(canonical, payload)
}

// DecodeLenient decodes wire CBOR for COSE messages (accepting non-sorted maps,
// non-preferred widths, and indefinite-length items) while enforcing ParseLimits.
func DecodeLenient(input []byte, limits ...ParseLimits) (mcbor.Value, error) {
	return decodeLenient(input, resolveLimits(limits...))
}

// decodeLenient decodes wire CBOR for COSE messages (accepting non-sorted maps,
// non-preferred integer/float widths, and indefinite-length items) while strictly
// enforcing ParseLimits and UTF-8 / structural well-formedness.
func decodeLenient(input []byte, limits ParseLimits) (mcbor.Value, error) {
	if err := limits.validate(); err != nil {
		return mcbor.Value{}, err
	}
	if err := limits.checkMessageSize(len(input)); err != nil {
		return mcbor.Value{}, err
	}
	d := &lenientDecoder{
		data:   input,
		limits: limits,
	}
	val, err := d.readItem(0)
	if err != nil {
		return mcbor.Value{}, err
	}
	if d.pos != len(input) {
		return mcbor.Value{}, newErrorf("Trailing bytes after CBOR data item (%d byte(s) remaining)!", len(input)-d.pos)
	}
	return val, nil
}

type lenientDecoder struct {
	data   []byte
	pos    int
	limits ParseLimits
	items  int
}

func (d *lenientDecoder) nextByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, newError("Unexpected end of CBOR input!")
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *lenientDecoder) readSlice(n int) ([]byte, error) {
	if n < 0 || n > len(d.data)-d.pos {
		return nil, newError("Unexpected end of CBOR input!")
	}
	s := d.data[d.pos : d.pos+n]
	d.pos += n
	return s, nil
}

func (d *lenientDecoder) readArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := d.nextByte()
		return uint64(b), err
	case ai == 25:
		s, err := d.readSlice(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(s)), nil
	case ai == 26:
		s, err := d.readSlice(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(s)), nil
	case ai == 27:
		s, err := d.readSlice(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(s), nil
	default:
		return 0, newErrorf("Invalid CBOR additional info %d!", ai)
	}
}

func (d *lenientDecoder) readChunk(major byte, prevLen int, depth int) ([]byte, error) {
	if err := d.limits.checkItem(depth, &d.items); err != nil {
		return nil, err
	}
	head, err := d.nextByte()
	if err != nil {
		return nil, err
	}
	if head>>5 != major || head&31 == 31 {
		return nil, newError("Expected a definite string chunk of the same type!")
	}
	rawLen, err := d.readArg(head & 31)
	if err != nil {
		return nil, err
	}
	if rawLen > uint64(math.MaxInt) {
		return nil, newError("CBOR chunk length overflow!")
	}
	chunkLen := int(rawLen)
	if chunkLen > math.MaxInt-prevLen {
		return nil, newError("CBOR string length overflow!")
	}
	if err := d.limits.checkStringSize(prevLen + chunkLen); err != nil {
		return nil, err
	}
	return d.readSlice(chunkLen)
}

func (d *lenientDecoder) readItem(depth int) (mcbor.Value, error) {
	if err := d.limits.checkItem(depth, &d.items); err != nil {
		return mcbor.Value{}, err
	}
	initial, err := d.nextByte()
	if err != nil {
		return mcbor.Value{}, err
	}
	major := initial >> 5
	ai := initial & 0x1F

	switch major {
	case 0:
		v, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		return mcbor.Uint64Value(v), nil
	case 1:
		v, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		// -1 - v
		n := new(big.Int).SetUint64(v)
		n.Add(n, big.NewInt(1))
		n.Neg(n)
		return mcbor.BigIntValue(n), nil
	case 2:
		if ai == 31 {
			var buf []byte
			for {
				if d.pos >= len(d.data) {
					return mcbor.Value{}, newError("Unterminated indefinite byte string!")
				}
				if d.data[d.pos] == 0xFF {
					d.pos++
					break
				}
				chunk, err := d.readChunk(2, len(buf), depth)
				if err != nil {
					return mcbor.Value{}, err
				}
				buf = append(buf, chunk...)
			}
			if buf == nil {
				buf = []byte{}
			}
			return mcbor.BytesValue(buf), nil
		}
		rawLen, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		if rawLen > uint64(math.MaxInt) {
			return mcbor.Value{}, newError("CBOR byte string length overflow!")
		}
		n := int(rawLen)
		if err := d.limits.checkStringSize(n); err != nil {
			return mcbor.Value{}, err
		}
		s, err := d.readSlice(n)
		if err != nil {
			return mcbor.Value{}, err
		}
		return mcbor.BytesValue(s), nil
	case 3:
		if ai == 31 {
			var buf []byte
			for {
				if d.pos >= len(d.data) {
					return mcbor.Value{}, newError("Unterminated indefinite text string!")
				}
				if d.data[d.pos] == 0xFF {
					d.pos++
					break
				}
				chunk, err := d.readChunk(3, len(buf), depth)
				if err != nil {
					return mcbor.Value{}, err
				}
				if !utf8.Valid(chunk) {
					return mcbor.Value{}, newError("Invalid UTF-8 in CBOR text string chunk!")
				}
				buf = append(buf, chunk...)
			}
			return mcbor.TextValue(string(buf)), nil
		}
		rawLen, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		if rawLen > uint64(math.MaxInt) {
			return mcbor.Value{}, newError("CBOR text string length overflow!")
		}
		n := int(rawLen)
		if err := d.limits.checkStringSize(n); err != nil {
			return mcbor.Value{}, err
		}
		s, err := d.readSlice(n)
		if err != nil {
			return mcbor.Value{}, err
		}
		if !utf8.Valid(s) {
			return mcbor.Value{}, newError("Invalid UTF-8 in CBOR text string!")
		}
		return mcbor.TextValue(string(s)), nil
	case 4:
		if ai == 31 {
			var items []mcbor.Value
			for {
				if d.pos >= len(d.data) {
					return mcbor.Value{}, newError("Unterminated indefinite CBOR array!")
				}
				if d.data[d.pos] == 0xFF {
					d.pos++
					break
				}
				item, err := d.readItem(depth + 1)
				if err != nil {
					return mcbor.Value{}, err
				}
				items = append(items, item)
			}
			if items == nil {
				items = []mcbor.Value{}
			}
			return mcbor.ArrayValue(items), nil
		}
		rawLen, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		if rawLen > uint64(d.limits.MaxItems) || rawLen > uint64(len(d.data)-d.pos) {
			return mcbor.Value{}, newError("CBOR array length exceeds limits or input size!")
		}
		n := int(rawLen)
		items := make([]mcbor.Value, 0, n)
		for i := 0; i < n; i++ {
			item, err := d.readItem(depth + 1)
			if err != nil {
				return mcbor.Value{}, err
			}
			items = append(items, item)
		}
		return mcbor.ArrayValue(items), nil
	case 5:
		if ai == 31 {
			var entries []mcbor.MapEntry
			for {
				if d.pos >= len(d.data) {
					return mcbor.Value{}, newError("Unterminated indefinite CBOR map!")
				}
				if d.data[d.pos] == 0xFF {
					d.pos++
					break
				}
				k, err := d.readItem(depth + 1)
				if err != nil {
					return mcbor.Value{}, err
				}
				v, err := d.readItem(depth + 1)
				if err != nil {
					return mcbor.Value{}, err
				}
				entries = append(entries, mcbor.MapEntry{Key: k, Value: v})
			}
			if entries == nil {
				entries = []mcbor.MapEntry{}
			}
			return mcbor.MapValue(entries), nil
		}
		rawLen, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		if rawLen > uint64(d.limits.MaxItems) || rawLen > uint64(len(d.data)-d.pos) {
			return mcbor.Value{}, newError("CBOR map length exceeds limits or input size!")
		}
		n := int(rawLen)
		entries := make([]mcbor.MapEntry, 0, n)
		for i := 0; i < n; i++ {
			k, err := d.readItem(depth + 1)
			if err != nil {
				return mcbor.Value{}, err
			}
			v, err := d.readItem(depth + 1)
			if err != nil {
				return mcbor.Value{}, err
			}
			entries = append(entries, mcbor.MapEntry{Key: k, Value: v})
		}
		return mcbor.MapValue(entries), nil
	case 6:
		tagNum, err := d.readArg(ai)
		if err != nil {
			return mcbor.Value{}, err
		}
		inner, err := d.readItem(depth + 1)
		if err != nil {
			return mcbor.Value{}, err
		}
		if tagNum == 2 && inner.Kind == mcbor.KindBytes {
			return mcbor.BigIntValue(new(big.Int).SetBytes(inner.BytesVal)), nil
		}
		if tagNum == 3 && inner.Kind == mcbor.KindBytes {
			n := new(big.Int).SetBytes(inner.BytesVal)
			n.Add(n, big.NewInt(1))
			n.Neg(n)
			return mcbor.BigIntValue(n), nil
		}
		return mcbor.TagValue(tagNum, inner), nil
	case 7:
		switch {
		case ai < 20:
			return mcbor.SimpleValue(ai), nil
		case ai == 20:
			return mcbor.BoolValue(false), nil
		case ai == 21:
			return mcbor.BoolValue(true), nil
		case ai == 22:
			return mcbor.NullValue(), nil
		case ai == 23:
			return mcbor.UndefinedValue(), nil
		case ai == 24:
			b, err := d.nextByte()
			if err != nil {
				return mcbor.Value{}, err
			}
			if b < 32 {
				return mcbor.Value{}, newErrorf("Invalid CBOR simple value %d in two-byte form!", b)
			}
			return mcbor.SimpleValue(b), nil
		case ai == 25:
			s, err := d.readSlice(2)
			if err != nil {
				return mcbor.Value{}, err
			}
			return mcbor.FloatValue(decodeHalfFloat(binary.BigEndian.Uint16(s))), nil
		case ai == 26:
			s, err := d.readSlice(4)
			if err != nil {
				return mcbor.Value{}, err
			}
			return mcbor.FloatValue(float64(math.Float32frombits(binary.BigEndian.Uint32(s)))), nil
		case ai == 27:
			s, err := d.readSlice(8)
			if err != nil {
				return mcbor.Value{}, err
			}
			return mcbor.FloatValue(math.Float64frombits(binary.BigEndian.Uint64(s))), nil
		case ai == 31:
			return mcbor.Value{}, newError("Unexpected CBOR break code (0xFF)!")
		default:
			return mcbor.Value{}, newErrorf("Invalid CBOR major-7 additional info %d!", ai)
		}
	default:
		return mcbor.Value{}, newError("Invalid CBOR major type!")
	}
}

func decodeHalfFloat(bits uint16) float64 {
	sign := (bits >> 15) & 1
	exp := int((bits >> 10) & 0x1F)
	frac := int(bits & 0x3FF)

	var val float64
	switch exp {
	case 0:
		val = math.Ldexp(float64(frac), -24)
	case 0x1F:
		if frac == 0 {
			val = math.Inf(1)
		} else {
			return math.NaN()
		}
	default:
		val = math.Ldexp(float64(1024+frac), exp-25)
	}
	if sign != 0 {
		val = -val
	}
	return val
}
