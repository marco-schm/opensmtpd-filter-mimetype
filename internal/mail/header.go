package mail

import (
	"fmt"
	"io"
	"mime"
	"regexp"
	"strconv"
	"strings"
)

// checkHeaders rejects headers that a mail client may read differently than
// this filter: conflicting duplicates, whitespace around the field name and
// bare CR characters, which some clients treat as a line break.
func checkHeaders(header map[string][]string) string {
	seen := map[string]string{}
	for key, values := range header {
		if strings.Contains(key, "\r") {
			return "Bare CR in header"
		}
		name := strings.ToLower(strings.TrimSpace(key))
		relevant := name == "content-type" || name == "content-disposition" || name == "content-transfer-encoding"
		if relevant && len(name) != len(key) {
			return "Malformed header field name"
		}
		for _, v := range values {
			if strings.Contains(v, "\r") {
				return "Bare CR in header"
			}
			if !relevant {
				continue
			}
			v = strings.TrimSpace(v)
			if first, ok := seen[name]; ok && first != v {
				return "Conflicting duplicate header"
			}
			seen[name] = v
		}
	}
	return ""
}

// extendedName matches RFC 2231 file name parameters: name*, name*0, name*0*.
var extendedName = regexp.MustCompile(`(?i)((?:file)?name)\*(?:([0-9]+)(\*?))?\s*=`)

// extendedBoundary matches an RFC 2231 encoded or continued boundary, which no
// known mailer generates but which can contradict a plain one.
var extendedBoundary = regexp.MustCompile(`(?i)boundary\*`)

// encodedWord matches the start of an RFC 2047 encoded word.
var encodedWord = regexp.MustCompile(`=\?[^?\s]*\?[bBqQ]\?`)

// parseMedia parses a Content-Type or Content-Disposition value and returns
// every file name in it. mime.ParseMediaType silently drops RFC 2231 names it
// cannot decode, so these are renamed to ordinary parameters beforehand and
// decoded here. ok is false if the value or one of the names is ambiguous.
func parseMedia(value string) (mediaType string, params map[string]string, names []string, ok bool) {
	value = extendedName.ReplaceAllStringFunc(value, func(m string) string {
		g := extendedName.FindStringSubmatch(m)
		switch {
		case g[2] == "":
			return g[1] + "-ext="
		case g[3] == "":
			return g[1] + "-plain" + g[2] + "="
		default:
			return g[1] + "-ext" + g[2] + "="
		}
	})
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil || mediaType == "" {
		return "", nil, nil, false
	}

	for _, base := range []string{"filename", "name"} {
		if v := params[base]; v != "" {
			names = append(names, v)
		}
		if v, found := params[base+"-ext"]; found {
			decoded, valid := decodeExtended(v)
			if !valid {
				return "", nil, nil, false
			}
			names = append(names, decoded)
		}
		joined, valid := joinContinuations(params, base)
		if !valid {
			return "", nil, nil, false
		}
		if joined != "" {
			names = append(names, joined)
		}
	}

	for i, n := range names {
		decoded, valid := decodeWords(n)
		if !valid {
			return "", nil, nil, false
		}
		names[i] = decoded
	}
	return mediaType, params, names, true
}

// joinContinuations assembles name*0, name*1, ... and requires the sections to
// be complete, since clients disagree on what to do with gaps.
func joinContinuations(params map[string]string, base string) (string, bool) {
	total := 0
	for key := range params {
		for _, prefix := range []string{base + "-plain", base + "-ext"} {
			rest := strings.TrimPrefix(key, prefix)
			if rest != key && rest != "" && strings.Trim(rest, "0123456789") == "" {
				total++
			}
		}
	}
	var sb strings.Builder
	for i := 0; i < total; i++ {
		plain, isPlain := params[fmt.Sprintf("%s-plain%d", base, i)]
		ext, isExt := params[fmt.Sprintf("%s-ext%d", base, i)]
		if isPlain == isExt {
			return "", false
		}
		if isPlain {
			sb.WriteString(plain)
			continue
		}
		decoded, valid := "", false
		if i == 0 {
			decoded, valid = decodeExtended(ext)
		} else {
			decoded, valid = percentDecode(ext)
		}
		if !valid {
			return "", false
		}
		sb.WriteString(decoded)
	}
	return sb.String(), true
}

// decodeExtended decodes charset'language'percent-encoded-text.
func decodeExtended(v string) (string, bool) {
	parts := strings.SplitN(v, "'", 3)
	if len(parts) != 3 || (parts[0] != "" && !asciiCompatible(parts[0])) {
		return "", false
	}
	return percentDecode(parts[2])
}

func percentDecode(s string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			sb.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		b, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", false
		}
		sb.WriteByte(byte(b))
		i += 2
	}
	return sb.String(), true
}

// decodeWords decodes RFC 2047 encoded words in a file name. Names that stay
// encoded are rejected, because a more lenient client may still decode them.
func decodeWords(name string) (string, bool) {
	dec := mime.WordDecoder{CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
		if !asciiCompatible(charset) {
			return nil, fmt.Errorf("unsupported charset")
		}
		return r, nil
	}}
	decoded, err := dec.DecodeHeader(name)
	if err != nil || encodedWord.MatchString(decoded) {
		return "", false
	}
	for _, c := range []byte(decoded) {
		if (c < 32 && c != '\t') || c == 127 {
			return "", false
		}
	}
	return decoded, true
}

// asciiCompatible reports whether ASCII characters, and with them the dot and
// the usual file extensions, are encoded as themselves in charset. The raw
// bytes can then be checked without converting the text.
func asciiCompatible(charset string) bool {
	charset, _, _ = strings.Cut(strings.ToLower(charset), "*") // RFC 2231 language suffix
	switch charset {
	case "us-ascii", "ascii", "utf-8", "utf8", "latin1", "macintosh", "tis-620",
		"gb2312", "gbk", "gb18030", "big5", "shift_jis", "euc-jp", "euc-kr", "ks_c_5601-1987":
		return true
	}
	for _, prefix := range []string{"iso-8859-", "windows-125", "windows-874", "cp125", "koi8-"} {
		if strings.HasPrefix(charset, prefix) {
			return true
		}
	}
	return false
}
