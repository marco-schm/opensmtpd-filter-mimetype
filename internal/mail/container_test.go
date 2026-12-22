package mail

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

const mimeExe = "Content-Type: multipart/mixed; boundary=\"I\"\n\n" +
	"--I\nContent-Type: application/octet-stream; name=\"evil.exe\"\n\nMZ\n--I--\n"

const ctOctet = "Content-Type: application/octet-stream; name=\""

func named(name string, data []byte) string {
	return partMail(ctOctet+name+"\"\nContent-Transfer-Encoding: base64", b64(data))
}

func TestMessageContainers(t *testing.T) {
	inner := "From: b@example.com\n" + mimeExe
	rejected := map[string]string{
		"message/partial":       "From: a@example.com\nContent-Type: message/partial; id=\"x\"; number=1; total=2\n\nhi\n",
		"message/external-body": partMail("Content-Type: message/external-body; access-type=URL; URL=\"http://example.com/\"", "Content-Type: text/plain\n\n"),
		"message/unknown":       partMail("Content-Type: message/unknown", inner),
		"message/global":        partMail("Content-Type: message/global", inner),
		"eml by name":           partMail(ctOctet+"mail.eml\"", inner),
		"rfc822 named .js":      partMail("Content-Type: message/rfc822; name=\"evil.js\"", "Subject: x\n\nhi"),
		"multipart named .js":   partMail("Content-Type: multipart/mixed; boundary=I; name=\"evil.js\"", "--I\n\nhi\n--I--"),
	}
	for name, raw := range rejected {
		if r := checkWith(t, prodAllowed, raw); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	clean := "From: b@example.com\nSubject: hi\n\nHallo\n"
	accepted := map[string]string{
		"delivery status": partMail("Content-Type: message/delivery-status", "Reporting-MTA: dns; mx.example.com\n\nAction: failed\n"),
		"read receipt":    partMail("Content-Type: message/disposition-notification", "Disposition: manual-action/MDN-sent-manually; displayed\n"),
		"rfc822":          partMail("Content-Type: message/rfc822; name=\"mail.eml\"", clean),
		"eml by name":     partMail(ctOctet+"mail.eml\"", clean),
	}
	for name, raw := range accepted {
		if r := checkWith(t, prodAllowed, raw); r != "" {
			t.Errorf("%s: rejected: %q", name, r)
		}
	}
}

func TestInlineEncodedFilesRejected(t *testing.T) {
	for name, body := range map[string]string{
		"uuencode":        "hi\n\nbegin 644 evil.exe\n#35J0\n`\nend\n",
		"uuencode base64": "begin-base64 644 evil.exe\nTVqQ\n====\n",
		"yEnc":            "=ybegin line=128 size=3 name=evil.exe\nabc\n=yend size=3\n",
	} {
		if r := checkWith(t, prodAllowed, "From: a@example.com\n\n"+body); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if r := checkWith(t, prodAllowed, "From: a@example.com\n\nWe\nbegin 2027 with news.\nbegin again\n"); r != "" {
		t.Errorf("prose rejected: %q", r)
	}
}

// ber encodes one element with a definite length.
func ber(tag byte, content ...[]byte) []byte {
	c := bytes.Join(content, nil)
	return append([]byte{tag, 0x83, byte(len(c) >> 16), byte(len(c) >> 8), byte(len(c))}, c...)
}

// berIndef encodes one constructed element with an indefinite length.
func berIndef(tag byte, content ...[]byte) []byte {
	return append(append([]byte{tag, 0x80}, bytes.Join(content, nil)...), 0, 0)
}

func oid(last byte) []byte {
	return []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, last}
}

func signedData(seq func(byte, ...[]byte) []byte, eContent []byte) []byte {
	encap := seq(0x30, oid(1))
	if eContent != nil {
		encap = seq(0x30, oid(1), seq(0xa0, eContent))
	}
	return seq(0x30, oid(2), seq(0xa0, seq(0x30, []byte{0x02, 0x01, 0x01}, ber(0x31), encap, ber(0x31))))
}

func TestSMIMEContentInspected(t *testing.T) {
	text := []byte("Content-Type: text/plain\r\n\r\nHallo\r\n")
	exe := []byte(strings.ReplaceAll(mimeExe, "\n", "\r\n"))
	half := len(exe) / 2
	accepted := map[string][]byte{
		"detached":            signedData(ber, nil),
		"detached indefinite": signedData(berIndef, nil),
		"signed text":         signedData(ber, ber(0x04, text)),
		"signed text chunked": signedData(berIndef, berIndef(0x24, ber(0x04, text[:9]), ber(0x04, text[9:]))),
		"encrypted":           ber(0x30, oid(3), ber(0xa0, ber(0x30, []byte{0x02, 0x01, 0x00}))),
	}
	for name, data := range accepted {
		if r := checkWith(t, reportAllowed, named("smime.p7m", data)); r != "" {
			t.Errorf("%s: rejected: %q", name, r)
		}
	}
	rejected := map[string][]byte{
		"signed exe":         signedData(ber, ber(0x04, exe)),
		"signed exe chunked": signedData(berIndef, berIndef(0x24, ber(0x04, exe[:half]), ber(0x04, exe[half:]))),
		"truncated":          signedData(ber, ber(0x04, text))[:60],
		"other content type": ber(0x30, oid(5), ber(0xa0, ber(0x04, exe))),
	}
	for name, data := range rejected {
		if r := checkWith(t, reportAllowed, named("smime.p7m", data)); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func tarball(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	tw.Write(body)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchiveMembersInspected(t *testing.T) {
	one := func(name string, data []byte) []byte { return makeZip(t, map[string][]byte{name: data}) }
	macro := one("word/vbaProject.bin", []byte("x"))
	clean := one("word/document.xml", []byte("<w:document/>"))
	evil := one("evil.exe", exeBytes)
	pad := bytes.Repeat([]byte("A"), 600)
	appleDouble := append([]byte{0, 5, 0x16, 7, 0, 2, 0, 0}, make([]byte, 100)...)

	rejected := map[string]string{
		"macro docx in zip":      named("a.zip", one("r.docx", macro)),
		"renamed zip in zip":     named("a.zip", one("r.dat", evil)),
		"7z in zip":              named("a.zip", one("r.7z", []byte("7z\xbc\xaf\x27\x1c\x00\x04"))),
		"rar without extension":  named("a.zip", one("r", []byte("Rar!\x1a\x07\x00"))),
		"unknown archive format": named("a.zip", one("r.ace", []byte("x"))),
		"exe renamed in zip":     named("a.zip", one("r.txt", exeBytes)),
		"exe in gz in zip":       named("a.zip", one("r.gz", gz(t, "", exeBytes))),
		"zip in tar.gz":          named("a.tar.gz", gz(t, "", tarball(t, "r.zip", evil))),
		"disguised zip in zip":   named("a.zip", one("r.zip", append(pad, evil...))),
		"NTFS stream suffix":     named("a.zip", one("evil.js:", []byte("x"))),
		"NUL in entry name":      named("a.zip", one("evil.js\x00.txt", []byte("x"))),
		"zip in AppleDouble":     named("a.zip", one("._r.zip", append(appleDouble, evil...))),
		"text before zip":        named("invoice.zip", append(pad, evil...)),
		"PDF magic before zip":   named("invoice.zip", append([]byte("%PDF-1.7\n"), evil...)),
		"text before docx":       named("invoice.docx", append(pad, macro...)),
		"text before 7z":         named("invoice.7z", append(pad, "7z\xbc\xaf\x27\x1c"...)),
		"unnamed zip with text":  partMail("Content-Type: application/zip\nContent-Transfer-Encoding: base64", b64(append(pad, evil...))),
		"exe in 2nd gzip member": named("a.gz", append(gz(t, "", nil), gz(t, "", exeBytes)...)),
		"tar disguised as gz":    named("a.tgz", gz(t, "", []byte("no tar"))),
	}
	allowed := map[string]bool{"application/zip": true, "application/x-gzip": true, "application/pdf": true, "text/plain": true}
	for name, raw := range rejected {
		if r := checkWith(t, allowed, raw); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	accepted := map[string]string{
		"docx in zip":         named("a.zip", one("r.docx", clean)),
		"embedded xlsx":       named("a.zip", one("r.docx", one("word/embeddings/t.xlsx", clean))),
		"tar.gz with docx":    named("a.tar.gz", gz(t, "a.tar", tarball(t, "r.docx", clean))),
		"tgz":                 named("a.tgz", gz(t, "", tarball(t, "r.txt", []byte("hi")))),
		"macOS resource fork": named("a.zip", one("__MACOSX/._r.docx", appleDouble)),
		"folder like archive": named("a.zip", one("backup.zip/", nil)),
		"split gzip members":  named("a.txt.gz", append(gz(t, "", []byte("a")), gz(t, "", []byte("b"))...)),
	}
	for name, raw := range accepted {
		if r := checkWith(t, allowed, raw); r != "" {
			t.Errorf("%s: rejected: %q", name, r)
		}
	}
}

func TestAdditionalBlockedExtensions(t *testing.T) {
	for _, name := range []string{"a.svg", "a.rdp", "a.iqy", "a.slk", "a.jnlp", "a.xht"} {
		if r := checkWith(t, prodAllowed, named(name, []byte("text"))); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}
