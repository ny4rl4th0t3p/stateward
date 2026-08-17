package istore

import (
	"encoding/binary"
	"fmt"
)

// This file decodes the small set of protobuf messages stateward needs from the
// rootmulti bookkeeping, using a hand-rolled minimal protobuf wire reader. We do
// NOT import the Cosmos SDK to get these types, deliberately: the SDK is a huge
// dependency whose API drifts across versions, and the on-disk wire format of
// these messages has been stable for years. A ~100-line reader we control is
// smaller, version-independent, and — because it never trusts field presence or
// lengths — safe to point at hostile input.
//
// Protobuf wire format, in brief (enough to read the code below):
//
// A message is a flat sequence of fields. Each field starts with a "tag"
// varint whose low 3 bits are the wire type and whose remaining high bits are
// the field number:  tag = (field_number << 3) | wire_type.
//
//	wire type 0 (varint):   the value is a base-128 varint that follows the tag.
//	wire type 2 (bytes):    a length varint follows the tag, then that many raw
//	                        bytes (used for strings, sub-messages, byte slices).
//	wire type 1 (i64):      exactly 8 bytes follow.
//	wire type 5 (i32):      exactly 4 bytes follow.
//
// A "varint" is a little-endian base-128 integer: each byte carries 7 bits of
// value, and its high bit (0x80) means "more bytes follow".
//
// The Cosmos messages we decode (field numbers matter; they are the contract):
//
//	Int64Value { 1: int64 value }                       // stored at key "s/latest"
//	CommitInfo { 1: int64 version;                       // stored at key "s/<version>"
//	             2: repeated StoreInfo store_infos;
//	             3: google.protobuf.Timestamp timestamp } // present all eras; ignored
//	StoreInfo  { 1: string name; 2: CommitID commit_id }
//	CommitID   { 1: int64 version; 2: bytes hash }        // hash = the store's IAVL root

// CommitID is one store's commit result: the version it was committed at and the
// 32-byte IAVL root hash of that store at that version.
type CommitID struct {
	Version int64
	Hash    []byte
}

// StoreInfo pairs a store's name (e.g. "bank", "wasm") with its CommitID. The
// set of StoreInfos in a CommitInfo is the authoritative list of stores at a
// height — stateward never hardcodes store names or assumes a chain's layout;
// it reads exactly what CommitInfo lists.
type StoreInfo struct {
	Name     string
	CommitID CommitID
}

// CommitInfo is the rootmulti commit record for one version: the version number
// and every store's (name, root hash). Its Merkle root over the StoreInfos is
// the chain's app hash (see the verify package). The timestamp field is present
// in every SDK era we have observed but is not part of the app-hash computation,
// so we skip it and record it only as an "unknown" field for diagnostics.
type CommitInfo struct {
	Version    int64
	StoreInfos []StoreInfo
	Unknown    []string // human-readable notes on fields we skipped (diagnostics)
}

// uvarint reads one base-128 varint from the front of b and returns the value
// plus the remaining bytes. It errors rather than panicking on a truncated or
// malformed varint — this decoder is pointed at snapshot bytes we do not trust.
func uvarint(b []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		// n == 0: buffer too short; n < 0: value overflows 64 bits.
		return 0, nil, fmt.Errorf("bad uvarint")
	}
	return v, b[n:], nil
}

// skipField advances past a field body whose tag we did not care to interpret,
// given its wire type. It is what lets the walker tolerate unknown fields (like
// the CommitInfo timestamp) and future additions without breaking.
func skipField(wire int, b []byte) ([]byte, error) {
	switch wire {
	case 0: // varint
		_, rest, err := uvarint(b)
		return rest, err
	case 1: // 64-bit fixed
		if len(b) < 8 {
			return nil, fmt.Errorf("short fixed64")
		}
		return b[8:], nil
	case 2: // length-delimited
		l, rest, err := uvarint(b)
		if err != nil || uint64(len(rest)) < l {
			return nil, fmt.Errorf("short bytes")
		}
		return rest[l:], nil
	case 5: // 32-bit fixed
		if len(b) < 4 {
			return nil, fmt.Errorf("short fixed32")
		}
		return b[4:], nil
	}
	return nil, fmt.Errorf("unsupported wire type %d", wire)
}

// eachField iterates the fields of one protobuf message, invoking fn for each.
// For wire type 0 it passes the decoded varint in `varint`; for wire type 2 it
// passes the raw payload bytes in `payload`; for the fixed wire types it calls
// fn with neither (payload nil) and skips the bytes. Any decode error stops the
// walk and is returned — no field body is ever read past the buffer.
func eachField(b []byte, fn func(field, wire int, varint uint64, payload []byte) error) error {
	for len(b) > 0 {
		tag, rest, err := uvarint(b)
		if err != nil {
			return err
		}
		field, wire := int(tag>>3), int(tag&7)
		switch wire {
		case 0: // varint value delivered to fn
			v, r2, err := uvarint(rest)
			if err != nil {
				return fmt.Errorf("field %d: %w", field, err)
			}
			if err := fn(field, wire, v, nil); err != nil {
				return err
			}
			b = r2
		case 2: // length-delimited payload delivered to fn
			l, r2, err := uvarint(rest)
			if err != nil || uint64(len(r2)) < l {
				return fmt.Errorf("field %d: short length-delimited payload", field)
			}
			if err := fn(field, wire, 0, r2[:l]); err != nil {
				return err
			}
			b = r2[l:]
		default: // fixed widths and anything else: notify fn, then skip the body
			r2, err := skipField(wire, rest)
			if err != nil {
				return err
			}
			if err := fn(field, wire, 0, nil); err != nil {
				return err
			}
			b = r2
		}
	}
	return nil
}

// WalkFields exposes the minimal protobuf field walker to other packages
// (e.g. bank/wasm value decoders) so they need not re-implement wire parsing.
func WalkFields(b []byte, fn func(field, wire int, varint uint64, payload []byte) error) error {
	return eachField(b, fn)
}

// DecodeCommitInfo decodes a CommitInfo message. Unknown fields (notably the
// field-3 timestamp) are recorded in Unknown as short descriptions rather than
// silently dropped, so diagnostic output can surface "what else was here".
func DecodeCommitInfo(b []byte) (*CommitInfo, error) {
	ci := &CommitInfo{}
	err := eachField(b, func(field, wire int, v uint64, payload []byte) error {
		switch {
		case field == 1 && wire == 0: // version
			ci.Version = int64(v)
		case field == 2 && wire == 2: // one repeated StoreInfo
			si, err := decodeStoreInfo(payload)
			if err != nil {
				return err
			}
			ci.StoreInfos = append(ci.StoreInfos, si)
		default:
			desc := fmt.Sprintf("field=%d wire=%d", field, wire)
			if wire == 0 {
				desc += fmt.Sprintf(" varint=%d", v)
			} else if payload != nil {
				desc += fmt.Sprintf(" len=%d hex=%x", len(payload), payload)
			}
			ci.Unknown = append(ci.Unknown, desc)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ci, nil
}

func decodeStoreInfo(b []byte) (StoreInfo, error) {
	var si StoreInfo
	err := eachField(b, func(field, wire int, _ uint64, payload []byte) error {
		switch {
		case field == 1 && wire == 2: // name
			si.Name = string(payload)
		case field == 2 && wire == 2: // commit_id sub-message
			cid, err := decodeCommitID(payload)
			if err != nil {
				return err
			}
			si.CommitID = cid
		}
		return nil
	})
	return si, err
}

func decodeCommitID(b []byte) (CommitID, error) {
	var cid CommitID
	err := eachField(b, func(field, wire int, v uint64, payload []byte) error {
		switch {
		case field == 1 && wire == 0: // version
			cid.Version = int64(v)
		case field == 2 && wire == 2: // hash bytes (the store's IAVL root)
			cid.Hash = append([]byte(nil), payload...)
		}
		return nil
	})
	return cid, err
}

// DecodeInt64Value decodes a gogoproto Int64Value {1: int64}. This is the type
// stored at "s/latest" — the pointer to the most recently committed version.
func DecodeInt64Value(b []byte) (int64, error) {
	var out int64
	err := eachField(b, func(field, wire int, v uint64, _ []byte) error {
		if field == 1 && wire == 0 {
			out = int64(v)
		}
		return nil
	})
	return out, err
}
