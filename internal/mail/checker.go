package mail

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/textproto"
	"path"
	"regexp"
	"strings"

	"github.com/marco-schm/opensmtpd-filter-mimetype/internal/logging"
)

// maxMultipartDepth bounds recursion into nested multipart containers and
// attached rfc822 messages. Anything nested deeper is rejected rather than
// skipped, so the limit cannot be used to smuggle attachments past the filter.
const maxMultipartDepth = 5

// DefaultBlockedExtensions lists file extensions that are rejected regardless
// of the sniffed content type: executables, scripts (which sniff as
// text/plain), shortcuts, disk images and macro-enabled Office formats.
var DefaultBlockedExtensions = []string{
	"exe", "com", "scr", "pif", "cpl", "msi", "msp", "mst", "msc", "dll", "ocx", "sys", "drv",
	"bat", "cmd", "ps1", "psm1", "psd1", "ps1xml", "psc1", "vb", "vbs", "vbe", "js", "jse",
	"wsf", "wsh", "wsc", "sct", "hta", "jar", "lnk", "url", "scf", "reg", "inf",
	"iso", "img", "vhd", "vhdx", "udf", "appx", "appxbundle", "msix", "msixbundle",
	"application", "appref-ms", "gadget", "chm", "hlp", "xll", "xla", "xlam", "docm", "dotm",
	"xlsm", "xltm", "pptm", "potm", "ppam", "ppsm", "sldm", "one", "onepkg", "ade", "adp",
	"mde", "accde", "settingcontent-ms", "library-ms", "search-ms", "apk", "dmg", "pkg",
	"htm", "html", "xhtml", "xht", "shtml", "mht", "mhtml", "svg", "svgz",
	"rdp", "iqy", "slk", "jnlp", "website", "diagcab", "diagcfg", "diagpkg", "theme", "themepack",
	"msh", "msh1", "msh2", "mshxml", "ppa", "wll", "pyw", "pyz", "pyzw",
	"command", "terminal", "scpt", "workflow", "desktop",
}

var blockedExt = toSet(DefaultBlockedExtensions)

// SetBlockedExtensions replaces the extension blocklist. An empty list keeps
// the built-in default.
func SetBlockedExtensions(exts []string) {
	if len(exts) == 0 {
		blockedExt = toSet(DefaultBlockedExtensions)
		return
	}
	blockedExt = toSet(exts)
}

func toSet(exts []string) map[string]bool {
	m := make(map[string]bool, len(exts))
	for _, e := range exts {
		e = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "."))
		if e != "" {
			m[e] = true
		}
	}
	return m
}

// whitespaceStripper wraps an io.Reader and strips CR, LF, space, and tab
// characters from the stream, so base64 decoding also works for parts whose
// lines contain whitespace the standard decoder would choke on.
type whitespaceStripper struct {
	r io.Reader
}

func (w *whitespaceStripper) Read(p []byte) (int, error) {
	for {
		n, err := w.r.Read(p)
		j := 0
		for i := 0; i < n; i++ {
			if p[i] != '\r' && p[i] != '\n' && p[i] != ' ' && p[i] != '\t' {
				p[j] = p[i]
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// readRest consumes the remainder of a body. An error means the content could
// not be decoded completely.
func readRest(body io.Reader) error {
	_, err := io.Copy(io.Discard, body)
	return err
}

// CheckMail returns an empty string if the mail is acceptable, otherwise the
// reason for rejection. Anything the parser cannot interpret unambiguously is
// rejected (fail closed), because mail clients are more lenient than Go's
// MIME parser and would otherwise display content the filter never saw.
func CheckMail(rawMail string, allowed map[string]bool, headerInspectSize int) string {
	if strings.TrimSpace(rawMail) == "" {
		return "Empty mail"
	}

	msg, err := mail.ReadMessage(strings.NewReader(rawMail))
	if err != nil {
		logging.Debug("Failed to parse mail headers")
		return "Malformed mail headers"
	}

	budget := &archiveBudget{entries: maxArchiveEntries, bytes: maxTotalArchiveBytes}
	return checkEntity(textproto.MIMEHeader(msg.Header), msg.Body, allowed, headerInspectSize, 0, budget)
}

// checkEntity inspects a single MIME entity and recurses into nested
// multipart containers and attached rfc822 messages.
func checkEntity(header textproto.MIMEHeader, body io.Reader, allowed map[string]bool, headerInspectSize, depth int, budget *archiveBudget) string {
	if reason := checkHeaders(header); reason != "" {
		return reason
	}

	mediaType := "text/plain"
	var params map[string]string
	var names []string
	ct := strings.TrimSpace(header.Get("Content-Type"))
	if ct != "" {
		var ok bool
		if mediaType, params, names, ok = parseMedia(ct); !ok {
			logging.Debug("Unparsable Content-Type header")
			return "Malformed Content-Type header"
		}
	}

	if cd := strings.TrimSpace(header.Get("Content-Disposition")); cd != "" {
		_, _, cdNames, ok := parseMedia(cd)
		if !ok {
			logging.Debug("Unparsable Content-Disposition header")
			return "Malformed Content-Disposition header"
		}
		names = append(names, cdNames...)
	}
	for _, name := range names {
		if ext := blockedExtension(name); ext != "" {
			return "Forbidden file extension ." + CleanString(ext)
		}
	}

	decoded, reason := decodeTransfer(header.Get("Content-Transfer-Encoding"), body)
	if reason != "" {
		return reason
	}

	switch {
	case messageTypes[mediaType] || (hasExtension(names, "eml") && !strings.HasPrefix(mediaType, "multipart/")):
		return checkMessage(decoded, allowed, headerInspectSize, depth+1, budget)

	case strings.HasPrefix(mediaType, "message/") && !reportTypes[mediaType]:
		// message/partial is reassembled and message/external-body fetched by
		// the client, so the real content never passes this filter.
		return "Forbidden message type"

	case strings.HasPrefix(mediaType, "multipart/"):
		if depth >= maxMultipartDepth {
			return "Multipart nesting too deep"
		}
		boundary := params["boundary"]
		if boundary == "" {
			return "Malformed multipart message: missing boundary"
		}
		if extendedBoundary.MatchString(ct) {
			return "Malformed multipart message: ambiguous boundary"
		}
		mr := multipart.NewReader(decoded, boundary)
		for {
			// NextRawPart, unlike NextPart, leaves quoted-printable parts and
			// their Content-Transfer-Encoding headers untouched, so
			// checkHeaders sees all of them.
			part, err := mr.NextRawPart()
			if err == io.EOF {
				return ""
			}
			if err != nil {
				// Never retry (NextRawPart can return the same error forever)
				// and never skip: the rest of the message is uninspected.
				logging.Debug("Multipart parse error")
				return "Malformed multipart message"
			}
			if reason := checkEntity(part.Header, part, allowed, headerInspectSize, depth+1, budget); reason != "" {
				return reason
			}
		}

	default:
		return checkLeaf(mediaType, names, decoded, allowed, headerInspectSize, depth, budget)
	}
}

// messageTypes are complete messages that clients open like a mail.
var messageTypes = map[string]bool{
	"message/rfc822": true,
	"message/global": true,
	"message/news":   true,
}

// reportTypes are machine-readable reports, which consist of header-like text.
var reportTypes = map[string]bool{
	"message/delivery-status":                 true,
	"message/disposition-notification":        true,
	"message/feedback-report":                 true,
	"message/tracking-status":                 true,
	"message/global-headers":                  true,
	"message/global-delivery-status":          true,
	"message/global-disposition-notification": true,
}

// checkMessage inspects a message contained in another one.
func checkMessage(r io.Reader, allowed map[string]bool, headerInspectSize, depth int, budget *archiveBudget) string {
	if depth > maxMultipartDepth {
		return "Multipart nesting too deep"
	}
	inner, err := mail.ReadMessage(r)
	if err != nil {
		logging.Debug("Failed to parse attached message")
		return "Malformed attached message"
	}
	return checkEntity(textproto.MIMEHeader(inner.Header), inner.Body, allowed, headerInspectSize, depth, budget)
}

func decodeTransfer(cte string, r io.Reader) (io.Reader, string) {
	switch v := strings.ToLower(strings.TrimSpace(cte)); v {
	case "", "7bit", "8bit", "binary":
		return r, ""
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &whitespaceStripper{r: r}), ""
	case "quoted-printable":
		return quotedprintable.NewReader(r), ""
	default:
		return nil, "Unsupported Content-Transfer-Encoding"
	}
}

// inlineFile matches files encoded in the text itself (uuencode, yEnc). Some
// clients show them as attachments.
var inlineFile = regexp.MustCompile(`(?:^|[\r\n])(?:begin(?:-base64)? [01]?[0-7]{3} [^\r\n]|=ybegin [^\r\n]*name=)`)

// checkLeaf inspects a single non-container part. names holds every file name
// the headers offer, since clients differ in which one they use.
func checkLeaf(mediaType string, names []string, body io.Reader, allowed map[string]bool, headerInspectSize, depth int, budget *archiveBudget) string {
	// io.ReadAll, unlike io.ReadFull, reports a decoding error separately from
	// a body that is merely shorter than headerInspectSize. Clients skip
	// invalid characters and would show content the filter never saw.
	head, err := io.ReadAll(io.LimitReader(body, int64(headerInspectSize)))
	if err != nil {
		return "Undecodable content"
	}
	realMime := sniff(head)

	// S/MIME (PKCS #7) is DER encoded and sniffs as octet-stream. Accept it
	// only if the content really is a PKCS #7 structure.
	isSMIME := realMime == "application/octet-stream" && isPKCS7(head) && allowedAny(allowed, pkcs7Types...)
	// Inline text bodies (plain/html alternatives) are always acceptable.
	isInlineText := len(names) == 0 && strings.HasPrefix(realMime, "text/")
	if !isSMIME && !isInlineText && !allowed[realMime] {
		return "Forbidden MIME type: " + CleanString(realMime)
	}
	format := archiveFormat(head)
	if disguisedArchive(names, mediaType, format) {
		return "Archive content does not match its name"
	}

	isArchive := realMime == "application/zip" || realMime == "application/x-gzip"
	if !isSMIME && !isInlineText && !isArchive {
		if readRest(body) != nil {
			return "Undecodable content"
		}
		return ""
	}
	data, err := io.ReadAll(io.MultiReader(bytes.NewReader(head), body))
	if err != nil {
		return "Undecodable content"
	}
	switch {
	case isArchive:
		return checkArchive(format, data, names, 0, budget)
	case isInlineText:
		if inlineFile.Match(data) {
			return "File encoded in message text"
		}
		return ""
	}
	content, ok := signedContent(data)
	if !ok {
		return "Malformed S/MIME content"
	}
	if content == nil {
		return ""
	}
	return checkMessage(bytes.NewReader(content), allowed, headerInspectSize, depth+1, budget)
}

func allowedAny(allowed map[string]bool, types ...string) bool {
	for _, t := range types {
		if allowed[t] {
			return true
		}
	}
	return false
}

// extension returns the lower-case extension of filename without the dot. It
// ignores what Windows drops when saving: trailing dots, spaces and the colon
// of an NTFS stream.
func extension(filename string) string {
	name := strings.ToLower(filename)
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.TrimRight(strings.TrimSpace(name), ".: \t")
	return strings.TrimSpace(strings.TrimPrefix(path.Ext(name), "."))
}

func hasExtension(names []string, ext string) bool {
	for _, n := range names {
		if extension(n) == ext {
			return true
		}
	}
	return false
}

// blockedExtension returns the blocked extension of filename, or "".
func blockedExtension(filename string) string {
	if ext := extension(filename); blockedExt[ext] {
		return ext
	}
	return ""
}

func sniff(head []byte) string {
	detected := http.DetectContentType(head)
	if mt, _, err := mime.ParseMediaType(detected); err == nil && mt != "" {
		return mt
	}
	return strings.ToLower(detected)
}
