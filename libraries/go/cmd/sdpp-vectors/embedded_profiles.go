package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
)

type embeddedProfile struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
	Input    string `json:"input_base64"`
	Detect   string `json:"detect"`
	Mode     string `json:"mode"`
}

// Final uncompressed DEFLATE block, independent of changes to compressor output.
func storedBlock(types string) []byte {
	n := len(types)
	return concat([]byte{1, byte(n), byte(n >> 8), ^byte(n), ^byte(n >> 8)}, []byte(types))
}

func officeInput(types string, deflate bool, comment string, extra ...string) []byte {
	var compressed []byte
	if deflate {
		compressed = storedBlock(types)
	}
	return officeZip(types, compressed, comment, extra...)
}

func officeZip(types string, compressed []byte, comment string, extra ...string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i, name := range append([]string{"[Content_Types].xml", "word/document.xml"}, extra...) {
		data := []byte("<document/>")
		if i == 0 {
			data = []byte(types)
		}
		n := uint32(len(data))
		h := &zip.FileHeader{Name: name, CRC32: crc32.ChecksumIEEE(data), UncompressedSize: n, UncompressedSize64: uint64(n)}
		if compressed != nil && i == 0 {
			h.Method = zip.Deflate
			data = compressed
		}
		h.CompressedSize, h.CompressedSize64 = uint32(len(data)), uint64(len(data))
		part, err := w.CreateRaw(h)
		must(err)
		_, err = part.Write(data)
		must(err)
	}
	must(w.SetComment(comment))
	must(w.Close())
	return buf.Bytes()
}

func embeddedProfiles(g *gen) []embeddedProfile {
	var profiles []embeddedProfile
	add := func(id, filename string, data []byte, detect, mode string) {
		profiles = append(profiles, embeddedProfile{id, filename, b64(data), detect, mode})
	}
	for _, binding := range []string{"js", "css", "json"} {
		name := "sample." + binding
		add(binding+"-opt-in", name, g.unsignedInput(binding, name), binding, "detached")
	}
	add("png-renamed", "wrong.js", g.input("sample.png"), "png", "embedded")
	add("html-fragment", "x.html", []byte("<p>fragment</p>"), "html", "detached")
	add("html-non-utf8", "x.html", []byte("<html>\xff</html>"), "html", "detached")
	add("html-conflicting-charset", "x.html", []byte(`<html><meta charset="UTF-8"><meta content="text/html; CHARSET = windows-1252"></html>`), "html", "detached")
	add("html-uncertain-charset", "x.html", []byte("<html>caf\xc3\xa9</html>"), "html", "detached")
	add("html-utf8-declaration", "x.html", []byte("<html><meta charset='UTF-8'>caf\xc3\xa9</html>"), "html", "embedded")
	add("html-legacy", "x.html", []byte("<html></html>\n<!--SDPP-BEGIN\nv=1\nSDPP-END-->\n"), "html", "detached")

	// MPEG-1 Layer III at 44.1 kHz: a 128 kb/s frame followed by a padded 160 kb/s frame.
	a, b := make([]byte, 417), make([]byte, 523)
	copy(a, []byte{255, 251, 144, 0})
	copy(b, []byte{255, 251, 162, 0})
	tag := []byte("ID3\x04\x00\x00\x00\x00\x00\x00")
	add("mp3-vbr", "song.MP3", concat(a, b), "mp3", "embedded")
	add("mp3-no-extension", "raw.bin", concat(a, b), "", "detached")
	add("mp3-tagged", "audio.bin", concat(tag, a, b), "mp3", "embedded")
	add("mp3-tag-only", "song.mp3", tag, "mp3", "detached")
	add("mp3-tag-limit", "song.mp3", concat(bytes.Repeat(tag, 15), a, b), "mp3", "embedded")
	add("mp3-tag-full", "song.mp3", concat(bytes.Repeat(tag, 16), a, b), "mp3", "detached")
	add("mp3-truncated-frame", "song.mp3", concat(a, b[:522]), "", "detached")
	add("mp3-aac", "song.mp3", []byte("\xff\xf1\x50\x80\x01\x7f\xfc"), "", "detached")
	add("mp3-isolated-header", "song.mp3", []byte("\xff\xfb\x90\x00text"), "", "detached")
	b[2] |= 4
	add("mp3-new-rate", "song.mp3", concat(a, b), "", "detached")
	add("mp3-id3-new-rate", "song.mp3", concat(tag, a, b), "mp3", "detached")

	const root = `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`
	const main = `<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>`
	const types = root + main + `</Types>`
	base := officeInput(types, false, "")
	add("docx-deflate", "wrong.xlsx", officeInput(types, true, "note"), "docx", "embedded")
	bad := func(id string, data []byte) { add("office-"+id, "x.docx", data, "", "detached") }
	for _, entry := range []struct{ id, name string }{
		{"case-alias", "WORD/document.xml"}, {"duplicate", "word/document.xml"}, {"dot", "word/./evil.xml"},
		{"parent", "a/../evil.xml"}, {"empty-segment", "xl//evil.xml"}, {"absolute", "/word/extra.xml"},
		{"drive", "D:/evil.xml"}, {"backslash", `word\evil.xml`}, {"escaped", "word/%64ocument.xml"},
		{"macro-part", "word/VbaProject.bin"}, {"signature", "_xmlsignatures/sig1.xml"}, {"two-formats", "xl/workbook.xml"},
	} {
		bad(entry.id, officeInput(types, false, "", entry.name))
	}
	bad("dummy-types", officeInput("<Types/>", false, ""))
	bad("wrong-namespace", officeInput("<Types>"+main+"</Types>", false, ""))
	bad("comment-only", officeInput(root+"<!--"+main+"--></Types>", false, ""))
	bad("duplicate-override", officeInput(root+main+main+"</Types>", false, ""))
	bad("macro-type", officeInput(root+`<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>`, true, ""))
	bad("wrong-mime", officeInput(root+`<Override PartName="/word/document.xml" ContentType="application/xml"/></Types>`, false, ""))
	bad("doctype", officeInput("<!DOCTYPE Types>"+types, false, ""))
	bad("second-eocd", officeInput(types, false, "PK\x05\x06"+string(make([]byte, 18))))
	bad("prefix", concat([]byte("prefix"), base))
	for _, field := range []struct {
		id     string
		offset int
	}{
		{"local-name", 30}, {"local-method", 8}, {"local-flags", 6}, {"local-crc", 14}, {"local-size", 18},
		{"disk", bytes.Index(base, []byte("PK\x01\x02")) + 34},
	} {
		corrupt := bytes.Clone(base)
		corrupt[field.offset] ^= 1
		bad(field.id, corrupt)
	}
	damaged := bytes.Clone(base)
	damaged[bytes.Index(base, []byte("Types xmlns"))] ^= 1
	bad("manifest-crc", damaged)
	compressed := storedBlock(types)
	bad("deflate-trailing", officeZip(types, concat(compressed, []byte{0}), ""))
	compressed[0] = 0 // No final block, even though all declared XML bytes were produced.
	bad("deflate-unfinished", officeZip(types, compressed, ""))
	huge := officeInput(types, true, "")
	for _, offset := range []int{22, bytes.Index(huge, []byte("PK\x01\x02")) + 24} {
		binary.LittleEndian.PutUint32(huge[offset:], 1048577)
	}
	bad("manifest-limit", huge)
	return profiles
}
