package mail

import "bytes"

var pkcs7Types = []string{
	"application/pkcs7-mime", "application/pkcs7-signature",
	"application/x-pkcs7-mime", "application/x-pkcs7-signature",
}

// oidPKCS7 is the DER encoding of OID 1.2.840.113549.1.7 (PKCS #7 content).
var oidPKCS7 = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07}

const (
	pkcs7SignedData    = 2
	pkcs7EnvelopedData = 3

	maxBERDepth = 16
)

func isPKCS7(head []byte) bool {
	if len(head) < 16 || head[0] != 0x30 {
		return false
	}
	return bytes.Contains(head[:min(len(head), 32)], oidPKCS7)
}

// signedContent returns the message wrapped in an opaque-signed PKCS #7
// structure, which clients display like any other mail. content is nil for
// detached signatures and for encrypted data, which cannot be inspected.
// ok is false if the structure is malformed or of another type.
func signedContent(data []byte) (content []byte, ok bool) {
	// ContentInfo ::= SEQUENCE { contentType OID, content [0] }
	info, _, ok := berExpect(data, 0x30)
	if !ok {
		return nil, false
	}
	oid, rest, ok := berExpect(info, 0x06)
	if !ok || len(oid) != 9 || !bytes.Equal(oid[:8], oidPKCS7[2:]) {
		return nil, false
	}
	switch oid[8] {
	case pkcs7EnvelopedData:
		return nil, true
	case pkcs7SignedData:
	default:
		return nil, false
	}
	explicit, _, ok := berExpect(rest, 0xa0)
	if !ok {
		return nil, false
	}
	// SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, ... }
	signed, _, ok := berExpect(explicit, 0x30)
	if !ok {
		return nil, false
	}
	if _, signed, ok = berExpect(signed, 0x02); !ok {
		return nil, false
	}
	if _, signed, ok = berExpect(signed, 0x31); !ok {
		return nil, false
	}
	encap, _, ok := berExpect(signed, 0x30)
	if !ok {
		return nil, false
	}
	if _, rest, ok = berExpect(encap, 0x06); !ok {
		return nil, false
	}
	if len(rest) == 0 {
		return nil, true // detached signature
	}
	if explicit, _, ok = berExpect(rest, 0xa0); !ok {
		return nil, false
	}
	tag, value, _, ok := berElement(explicit, 0)
	if !ok {
		return nil, false
	}
	content = []byte{} // non-nil even if empty
	return berOctets(content, tag, value, 0)
}

func berExpect(b []byte, want byte) (value, rest []byte, ok bool) {
	tag, value, rest, ok := berElement(b, 0)
	return value, rest, ok && tag == want
}

// berElement splits the first BER element off b. Go's encoding/asn1 supports
// only DER, but mailers use indefinite lengths for S/MIME.
func berElement(b []byte, depth int) (tag byte, value, rest []byte, ok bool) {
	if depth > maxBERDepth || len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, false
	}
	tag = b[0]
	length := int(b[1])
	b = b[2:]
	if length == 0x80 {
		if tag&0x20 == 0 {
			return 0, nil, nil, false
		}
		for pos := 0; ; {
			if bytes.HasPrefix(b[pos:], []byte{0, 0}) {
				return tag, b[:pos], b[pos+2:], true
			}
			_, _, tail, ok := berElement(b[pos:], depth+1)
			if !ok {
				return 0, nil, nil, false
			}
			pos = len(b) - len(tail)
		}
	}
	if length > 0x80 {
		n := length & 0x7f
		if n > 4 || n > len(b) {
			return 0, nil, nil, false
		}
		var l uint64
		for _, c := range b[:n] {
			l = l<<8 | uint64(c)
		}
		b = b[n:]
		if l > uint64(len(b)) {
			return 0, nil, nil, false
		}
		length = int(l)
	}
	if length > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[:length], b[length:], true
}

// berOctets appends an OCTET STRING, which may be split into chunks, to dst.
func berOctets(dst []byte, tag byte, value []byte, depth int) ([]byte, bool) {
	switch {
	case tag == 0x04:
		return append(dst, value...), true
	case tag != 0x24 || depth > maxBERDepth:
		return nil, false
	}
	for len(value) > 0 {
		t, v, rest, ok := berElement(value, 0)
		if !ok {
			return nil, false
		}
		if dst, ok = berOctets(dst, t, v, depth+1); !ok {
			return nil, false
		}
		value = rest
	}
	return dst, true
}
