package mail

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

const scriptBody = "var s = new ActiveXObject('WScript.Shell');"

// partMail wraps a single part with the given header block and body.
func partMail(header, body string) string {
	return "From: a@example.com\nContent-Type: multipart/mixed; boundary=\"B\"\n\n" +
		"--B\nContent-Type: text/plain\n\nHallo\n" +
		"--B\n" + header + "\n\n" + body + "\n--B--\n"
}

// Lenient clients skip invalid base64 characters, so a decode error must not
// be treated as the end of the attachment.
func TestUndecodableBodyRejected(t *testing.T) {
	z := b64(makeZip(t, map[string][]byte{"invoice.exe": exeBytes}))
	long := b64(bytes.Repeat([]byte("harmless text "), 200))
	named := "Content-Type: application/zip; name=\"invoice.zip\"\nContent-Transfer-Encoding: base64"
	unnamed := "Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64"
	cases := map[string]string{
		"garbage before zip":        partMail(named, "!"+z),
		"garbage before unnamed":    partMail(unnamed, "!"+b64(exeBytes)),
		"garbage after sniffed":     partMail(unnamed, long+"!"+b64(exeBytes)),
		"truncated base64":          partMail(unnamed, "SGFsbG8gV2VsdA"),
		"invalid quoted-printable":  partMail("Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable", "hi\x01MZ"),
		"single part, no multipart": "From: a@example.com\nContent-Transfer-Encoding: base64\n\n!" + b64(exeBytes),
	}
	for name, raw := range cases {
		if r := checkWith(t, prodAllowed, raw); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHiddenFilenameRejected(t *testing.T) {
	word := base64.StdEncoding.EncodeToString([]byte("evil.js"))
	const ct = "Content-Type: application/octet-stream"
	const cd = "\nContent-Disposition: attachment; "
	cases := map[string]string{
		"RFC 2231 windows-1252":        ct + cd + "filename*=windows-1252''evil.js",
		"RFC 2231 quoted":              ct + cd + "filename*=\"iso-8859-1''evil.js\"",
		"RFC 2231 empty charset":       ct + cd + "filename*=''evil.js",
		"RFC 2231 without charset":     ct + cd + "filename*=evil.js",
		"RFC 2231 unknown charset":     ct + cd + "filename*=utf-7''evil.js",
		"RFC 2231 NUL":                 ct + cd + "filename*=utf-8''evil.js%00.txt",
		"RFC 2231 bad escape":          ct + cd + "filename*=windows-1252''%zz.js",
		"RFC 2231 next to plain":       ct + cd + "filename=\"a.txt\"; filename*=windows-1252''evil.js",
		"plain next to RFC 2231":       ct + cd + "filename=\"evil.js\"; filename*=utf-8''a.txt",
		"continuation":                 ct + cd + "filename*0*=windows-1252''ev; filename*1=\"il.js\"",
		"continuation with gap":        ct + cd + "filename*0=\"evil\"; filename*2=\".js\"",
		"continuation, huge index":     ct + cd + "filename=\"a.txt\"; filename*99999999999999999999=\"evil.js\"",
		"RFC 2047 windows-1252":        ct + cd + "filename=\"=?windows-1252?B?" + word + "?=\"",
		"RFC 2047 unknown charset":     ct + cd + "filename=\"=?utf-7?B?" + word + "?=\"",
		"RFC 2047 missing padding":     ct + cd + "filename=\"=?utf-8?B?ZXZpbC5qcw?=\"",
		"name differs from filename":   ct + "; name=\"evil.js\"" + cd + "filename=\"a.txt\"",
		"RFC 2231 name in ContentType": ct + "; name*=windows-1252''evil.js",
	}
	for name, header := range cases {
		if r := checkWith(t, prodAllowed, partMail(header, scriptBody)); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNonASCIIFilenamesAllowed(t *testing.T) {
	const ct = "Content-Type: text/plain"
	const cd = "\nContent-Disposition: attachment; "
	cases := map[string]string{
		"RFC 2231 utf-8":        ct + cd + "filename*=UTF-8''Gr%C3%BC%C3%9Fe.txt",
		"RFC 2231 iso-8859-1":   ct + cd + "filename*=iso-8859-1'de'Gr%FC%DFe.txt",
		"RFC 2231 and plain":    ct + cd + "filename=\"Gruesse.txt\"; filename*=windows-1252''Gr%FC%DFe.txt",
		"RFC 2231 continuation": ct + cd + "filename*0*=windows-1252''Gr%FC; filename*1*=%DFe; filename*2=\".txt\"",
		"RFC 2047 windows-1252": ct + "; name=\"=?windows-1252?Q?Gr=FC=DFe.txt?=\"" + cd + "filename=\"=?windows-1252?Q?Gr=FC=DFe.txt?=\"",
		"RFC 2047 split words":  ct + cd + "filename=\"=?iso-8859-15?Q?Gr=FC=DF?= =?iso-8859-15?Q?e.txt?=\"",
	}
	for name, header := range cases {
		if r := checkWith(t, prodAllowed, partMail(header, "hallo")); r != "" {
			t.Errorf("%s: rejected: %q", name, r)
		}
	}
}

func TestAmbiguousHeadersRejected(t *testing.T) {
	hidden := "--I\nContent-Type: application/octet-stream; name=\"evil.exe\"\nContent-Transfer-Encoding: base64\n\n" + b64(exeBytes) + "--I--\n"
	const mp = "multipart/mixed; boundary=\"I\""
	const other = "Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"a.txt\"\n"
	cases := map[string]string{
		"duplicate Content-Type":          "From: a@example.com\nContent-Type: text/plain\nContent-Type: " + mp + "\n\n" + hidden,
		"space before colon":              "From: a@example.com\nContent-Type : " + mp + "\n\n" + hidden,
		"bare CR in header":               "From: a@example.com\nX-A: b\rContent-Type: " + mp + "\n\n" + hidden,
		"extended boundary":               "From: a@example.com\nContent-Type: multipart/mixed; boundary=\"X\"; boundary*=utf-8''I\n\n" + hidden,
		"duplicate Content-Disposition":   partMail(other+"Content-Disposition: attachment; filename=\"evil.js\"", scriptBody),
		"duplicate transfer encoding":     partMail("Content-Type: text/plain\nContent-Transfer-Encoding: 7bit\nContent-Transfer-Encoding: base64", b64(exeBytes)),
		"duplicate encoding, first is qp": partMail("Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\nContent-Transfer-Encoding: base64", "TVqQAAMA"),
		"duplicate in attached message":   partMail("Content-Type: message/rfc822", "From: b@example.com\nContent-Type: text/plain\nContent-Type: "+mp+"\n\n"+hidden),
	}
	for name, raw := range cases {
		if r := checkWith(t, prodAllowed, raw); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	// Repeating the same value is sloppy but unambiguous.
	same := "From: a@example.com\nContent-Type: text/plain\nContent-Type: text/plain\n\nhi\n"
	if r := checkWith(t, prodAllowed, same); r != "" {
		t.Errorf("identical duplicate header rejected: %q", r)
	}
}

// repeatEntry returns a one-entry ZIP whose central directory lists the entry
// n times, so a tiny archive expands to n times its content.
func repeatEntry(t *testing.T, archive []byte, n int) []byte {
	t.Helper()
	cd := bytes.LastIndex(archive, []byte("PK\x01\x02"))
	end := bytes.LastIndex(archive, []byte("PK\x05\x06"))
	if cd < 0 || end < cd {
		t.Fatal("no central directory")
	}
	record := archive[cd:end]
	out := append([]byte{}, archive[:cd]...)
	out = append(out, bytes.Repeat(record, n)...)
	eocd := append([]byte{}, archive[end:]...)
	binary.LittleEndian.PutUint16(eocd[8:], uint16(n))
	binary.LittleEndian.PutUint16(eocd[10:], uint16(n))
	binary.LittleEndian.PutUint32(eocd[12:], uint32(len(record)*n))
	return append(out, eocd...)
}

func storedZip(t *testing.T, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "a.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(make([]byte, size))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The archive limits apply to the whole mail, not to each nested archive.
func TestArchiveBudgetIsSharedAcrossMail(t *testing.T) {
	big := makeZip(t, map[string][]byte{"a.zip": storedZip(t, 40<<20)})
	attach := func(archives ...[]byte) string {
		var sb strings.Builder
		sb.WriteString("From: a@example.com\nContent-Type: multipart/mixed; boundary=\"B\"\n\n")
		for _, a := range archives {
			sb.WriteString("--B\nContent-Type: application/zip; name=\"a.zip\"\nContent-Transfer-Encoding: base64\n\n" + b64(a))
		}
		sb.WriteString("--B--\n")
		return sb.String()
	}
	if r := checkWith(t, prodAllowed, attach(big)); r != "" {
		t.Errorf("single nested archive rejected: %q", r)
	}
	if r := checkWith(t, prodAllowed, attach(repeatEntry(t, big, 5))); r == "" {
		t.Error("overlapping entries: accepted")
	}
	if r := checkWith(t, prodAllowed, attach(big, big, big)); r == "" {
		t.Error("several attachments: accepted")
	}
	many := repeatEntry(t, makeZip(t, map[string][]byte{"a.txt": []byte("x")}), 6000)
	if r := checkWith(t, prodAllowed, attach(many)); r != "" {
		t.Errorf("6000 entries rejected: %q", r)
	}
	if r := checkWith(t, prodAllowed, attach(many, many)); r == "" {
		t.Error("entry limit is not shared: accepted")
	}
}
