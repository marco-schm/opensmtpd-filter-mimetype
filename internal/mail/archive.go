package mail

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"path"
	"strings"
)

// Limits for archive inspection. Nested archives are decompressed in memory, so
// both their size and the nesting depth are bounded (zip bombs).
// maxArchiveEntries and maxTotalArchiveBytes apply to all archives of a mail
// together: a small ZIP can list the same nested archive thousands of times.
// The depth leaves room for a spreadsheet embedded in a document in a .tar.gz.
const (
	maxArchiveDepth       = 4
	maxArchiveEntries     = 10000
	maxNestedArchiveBytes = 50 << 20
	maxTotalArchiveBytes  = 100 << 20
	memberHeadSize        = 512
)

// archiveBudget tracks what is left of the per-mail archive limits.
type archiveBudget struct {
	entries int
	bytes   int64
}

func (b *archiveBudget) takeEntries(n int) bool {
	b.entries -= n
	return b.entries >= 0
}

// readAll decompresses r. ok is false if the per-archive or the per-mail limit
// is exceeded.
func (b *archiveBudget) readAll(r io.Reader) (data []byte, ok bool, err error) {
	limit := min(int64(maxNestedArchiveBytes), b.bytes)
	data, err = io.ReadAll(io.LimitReader(r, limit+1))
	b.bytes -= int64(len(data))
	return data, int64(len(data)) <= limit, err
}

// Archive formats. Only ZIP, gzip and tar can be inspected.
const (
	formatZip         = "zip"
	formatGzip        = "gzip"
	formatTar         = "tar"
	formatUnsupported = "unsupported" // known extension, no detection
)

var archiveMagic = []struct{ format, magic string }{
	{formatZip, "PK\x03\x04"},
	{formatZip, "PK\x05\x06"}, // empty archive
	{formatGzip, "\x1f\x8b"},
	{"7z", "7z\xbc\xaf\x27\x1c"},
	{"rar", "Rar!\x1a\x07"},
	{"xz", "\xfd7zXZ\x00"},
	{"bzip2", "BZh"},
	{"cab", "MSCF"},
	{"zstd", "\x28\xb5\x2f\xfd"},
}

var archiveExtensions = map[string]string{
	"zip": formatZip, "docx": formatZip, "dotx": formatZip, "xlsx": formatZip, "xltx": formatZip,
	"xlsb": formatZip, "pptx": formatZip, "potx": formatZip, "ppsx": formatZip, "vsdx": formatZip,
	"odt": formatZip, "ott": formatZip, "ods": formatZip, "ots": formatZip, "odp": formatZip,
	"otp": formatZip, "odg": formatZip, "epub": formatZip,
	"gz": formatGzip, "tgz": formatGzip, "tar": formatTar,
	"7z": "7z", "rar": "rar", "xz": "xz", "txz": "xz", "bz2": "bzip2", "tbz": "bzip2", "tbz2": "bzip2",
	"cab": "cab", "zst": "zstd",
	"ace": formatUnsupported, "arj": formatUnsupported, "lzh": formatUnsupported, "lha": formatUnsupported,
	"lz": formatUnsupported, "lzma": formatUnsupported, "z": formatUnsupported,
}

// archiveFormat detects an archive by its magic bytes and returns "" for
// everything else.
func archiveFormat(head []byte) string {
	for _, m := range archiveMagic {
		if bytes.HasPrefix(head, []byte(m.magic)) {
			return m.format
		}
	}
	if len(head) >= 262 && string(head[257:262]) == "ustar" {
		return formatTar
	}
	return ""
}

// disguisedArchive reports whether a name promises an archive that the content
// does not start with. Unpackers skip leading junk, so such a file would open
// normally although it was never inspected as an archive. The declared type
// counts only if there is no name, because clients then derive one from it.
func disguisedArchive(names []string, mediaType, format string) bool {
	for _, n := range names {
		if want := archiveExtensions[extension(n)]; want != "" && want != format {
			return true
		}
	}
	if len(names) > 0 {
		return false
	}
	switch {
	case mediaType == "application/zip", mediaType == "application/x-zip-compressed",
		strings.HasPrefix(mediaType, "application/vnd.openxmlformats-officedocument."),
		strings.HasPrefix(mediaType, "application/vnd.oasis.opendocument."):
		return format != formatZip
	}
	return false
}

// checkArchive inspects data, an archive in the given format. names are the
// possible names of the archive itself.
func checkArchive(format string, data []byte, names []string, depth int, budget *archiveBudget) string {
	if depth >= maxArchiveDepth {
		return "Archive nesting too deep"
	}
	switch format {
	case formatZip:
		return checkZip(data, depth, budget)
	case formatGzip:
		return checkGzip(data, names, depth, budget)
	case formatTar:
		return checkTar(data, depth, budget)
	}
	return "Archive format cannot be inspected"
}

// checkMemberName checks the name of a file inside an archive.
func checkMemberName(name string) string {
	for _, c := range []byte(name) {
		if c < 32 || c == 127 {
			return "Malformed file name in archive"
		}
	}
	if blockedExtension(name) != "" {
		return "Forbidden file in archive"
	}
	base := memberBase(name)
	if base == "vbaproject.bin" || base == "vbadata.xml" {
		return "Office document with macros"
	}
	return ""
}

func memberBase(name string) string {
	return strings.ToLower(path.Base(strings.ReplaceAll(name, `\`, "/")))
}

// checkMember inspects the content of a file inside an archive. Archives are
// recognized by content, so renaming one does not hide it.
func checkMember(r io.Reader, names []string, depth int, budget *archiveBudget) string {
	head, err := io.ReadAll(io.LimitReader(r, memberHeadSize))
	if err != nil {
		return "Unreadable file in archive"
	}
	full := io.MultiReader(bytes.NewReader(head), r)

	// macOS stores metadata of report.docx as ._report.docx.
	if bytes.HasPrefix(head, []byte("\x00\x05\x16\x07")) && len(names) == 1 && strings.HasPrefix(memberBase(names[0]), "._") {
		data, ok, err := budget.readAll(full)
		if err != nil || !ok || bytes.Contains(data, []byte("PK\x03\x04")) {
			return "Malformed AppleDouble file in archive"
		}
		return ""
	}

	format := archiveFormat(head)
	if disguisedArchive(names, "", format) {
		return "Archive content does not match its name"
	}
	if format != "" {
		data, ok, err := budget.readAll(full)
		if err != nil {
			return "Unreadable nested archive"
		}
		if !ok {
			return "Nested archive too large to inspect"
		}
		return checkArchive(format, data, names, depth, budget)
	}
	if isExecutable(head) {
		return "Executable in archive"
	}
	return ""
}

func isExecutable(head []byte) bool {
	if bytes.HasPrefix(head, []byte("MZ")) {
		return sniff(head) == "application/octet-stream" // not a text starting with MZ
	}
	for _, magic := range []string{"\x7fELF", "\xca\xfe\xba\xbe", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe"} {
		if bytes.HasPrefix(head, []byte(magic)) {
			return true
		}
	}
	return false
}

// checkGzip inspects a gzip file (e.g. a DMARC or TLS-RPT report) including
// all concatenated members, which unpackers join into one file.
func checkGzip(data []byte, names []string, depth int, budget *archiveBudget) string {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "Unreadable gzip archive"
	}
	defer zr.Close()

	var innerNames []string
	if zr.Name != "" {
		innerNames = append(innerNames, zr.Name)
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if s, ok := strings.CutSuffix(n, ".tgz"); ok {
			n = s + ".tar"
		}
		innerNames = append(innerNames, strings.TrimSuffix(n, ".gz"))
	}
	for _, n := range innerNames {
		if reason := checkMemberName(n); reason != "" {
			return reason
		}
	}
	return checkMember(zr, innerNames, depth+1, budget)
}

func checkTar(data []byte, depth int, budget *archiveBudget) string {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return ""
		}
		if err != nil {
			return "Unreadable tar archive"
		}
		if !budget.takeEntries(1) {
			return "Archive has too many entries"
		}
		if reason := checkMemberName(h.Name); reason != "" {
			return reason
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if reason := checkMember(tr, []string{h.Name}, depth+1, budget); reason != "" {
			return reason
		}
	}
}

// checkZip inspects a ZIP archive, including Office Open XML documents.
func checkZip(data []byte, depth int, budget *archiveBudget) string {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "Unreadable ZIP archive"
	}
	if !budget.takeEntries(len(zr.File)) {
		return "Archive has too many entries"
	}
	for _, f := range zr.File {
		if reason := checkMemberName(f.Name); reason != "" {
			return reason
		}
		if strings.HasSuffix(f.Name, "/") && f.UncompressedSize64 == 0 {
			continue
		}
		if f.Flags&0x1 != 0 {
			// Only the name of an encrypted file is readable.
			if archiveExtensions[extension(f.Name)] != "" {
				return "Encrypted nested archive"
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "Unreadable file in archive"
		}
		reason := checkMember(rc, []string{f.Name}, depth+1, budget)
		rc.Close()
		if reason != "" {
			return reason
		}
	}
	return ""
}
