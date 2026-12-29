---
title: "Simple Domain Provenance Protocol (SDPP): Embedded Signature Bindings"
abbrev: "SDPP-EMB"
docname: draft-lavista-sdpp-embedded-05
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-12-28
workgroup: Individual Submission
pi: [toc, sortrefs, symrefs]
author:
  - name: Juan Lavista Ferres
    ins: J. Lavista Ferres
normative:
  SDPPCORE:
    title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-06
  RFC4648:
  RFC5234:
  RFC7405:
  RFC8259:
  PDF17:
    title: "Document management -- Portable document format -- Part 1: PDF 1.7"
    author:
      - org: International Organization for Standardization
    date: 2008
    seriesinfo:
      ISO: 32000-1:2008
    target: https://pdfa.org/resource/pdf-specification-archive/
  PDF20:
    title: "Document management -- Portable document format -- Part 2: PDF 2.0"
    author:
      - org: International Organization for Standardization
    date: 2020
    seriesinfo:
      ISO: 32000-2:2020
    target: https://www.iso.org/standard/75839.html
informative:
  PDFATTACKS:
    title: "1 Trillion Dollar Refund: How To Spoof PDF Signatures"
    author:
      - name: Vladislav Mladenov
      - name: Christian Mainka
      - name: Karsten Meyer zu Selhausen
        ins: K. Meyer zu Selhausen
      - name: Martin Grothe
      - name: Juraj Somorovsky
    date: 2019
    target: https://www.ndss-symposium.org/ndss-paper/1-trillion-dollar-refund-how-to-spoof-pdf-signatures/
  SDPPEVIDENCE:
    title: "Simple Domain Provenance Protocol (SDPP): Optional Time and Archived DNSSEC Evidence"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-evidence-05
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
--- abstract

An SDPP signature can travel in a file rather than beside it. This document defines common rules and sixteen reversible placements for images, video, audio, documents and text. They authenticate the original file bytes, not a rendering, linked resources or the safety of opening the file.

--- middle

# Introduction

An embedded signature avoids distributing a sidecar, at the cost of understanding the container and proving that signature storage cannot change the interpretation of the protected content. The detached binding in {{SDPPCORE}} needs no format parser. Prefer it when a profile does not apply, a tool rewrites the file, or the consuming application might interpret the signature as content.

# Requirements Language

{::boilerplate bcp14-tagged}

# Scope and Conformance

An implementation claiming an embedded binding MUST implement {{SDPPCORE}}, the common rules below and that binding's complete profile. Implementations MAY support a subset and MUST identify which. No embedded binding is required for core conformance. The choice of container does not change the signing algorithm, domain identity, key discovery or authorization rules.

# Common Rules for Embedded Bindings {#common}

## Payload and protected bytes

Let `P` be exactly the octets of a correctly framed core sidecar: one to sixteen printable ASCII record lines, each ending in LF, including the last. The payload is stored in a single logical block. The record semantics are evaluated individually by the core. A malformed or unsupported record is not grounds to drop its correctly framed neighbors.

For each supported format, `insert(C,P)` adds the prescribed framing to the original protected bytes `C`; `split(file)` recovers `C` and `P`, or indicates absence. Parse the container at its structural boundaries; never extract a block by a substring search. Markers in arbitrary binary data are not placements. After extraction require the supported profile and `insert(C,P) == file` byte for byte, including every size, separator, prefix and pad. Unless explicitly stated, split removes exactly the described structure and returns its payload, and insert changes no other octets. Do not render, normalize, re-encode, recompress or repair `C`.

Use the specified lowercase identifier `F` in the core signing input `I`, not a filename or detected MIME type. A record moved to another format or to a sidecar cannot authenticate under that other identifier. All integer fields are unsigned. Hexadecimal octets are written in pairs; quoted text is literal ASCII. In framing descriptions `LF` means the single octet `0A`, `NUL` means `00`, `N` is the length of `P` in octets and concatenation adds no implicit separators.

## Choosing the binding

For automatic selection apply these tests in order. Detection selects a parser, not an authorization result. A known binary prefix takes precedence over a misleading filename. Never try a different binding to rescue a failed check.

1. Select a ZIP package by its first local file header and classify it using the Office profile. Otherwise test PNG, JPEG, WebP, GIF, `%PDF-`, MOV, MP4, WebM and MP3 by their leading bytes and structural tests, in that order. Headerless MP3 also requires a `.mp3` filename. Refuse ambiguous packages.
2. Recognize signed text without a filename: the HTML prefix at octet zero, a terminating JavaScript or CSS block with its opening marker, or a JSON object with the final reserved member, in that order. A signed file's framing takes precedence over its suffix.
3. Select the corresponding text parser by case-insensitive final extension. Check for malformed or misplaced reserved markers even when no extension matches. In the absence of a filename a complete HTML document or JSON object can also select its parser.
4. Otherwise the embedded type is unsupported. Do not guess from a generic text fragment or an arbitrary frame sync word.

The filename is advisory for selection only and is not signed. An explicitly supplied detached sidecar selects the core detached binding over the entire supplied content file, not an embedded reconstruction.

## Limits, signing and co-signing

Enforce the core limits before allocating or decoding, including the signed portion, record line, evidence count, number of records and total SDPP data. In particular, **all framing counts**: both `N` and the increase in file length MUST fit the core per-file limit. Capacity below includes only the additional constraints of the binding. Check lengths for overflow and against the actual remaining input.

Sign the exact `C` under `F`. A co-signer extracts the existing block and appends a line to `P` in the same block without changing `C` or discarding any earlier record, including an unsupported one. If preservation is not possible, decline the rewrite. Verify the round trip before returning the signed file. Never modify the original on failure, including insufficient capacity. A signer MAY instead create a new detached signature over the complete unchanged file with `F` set to `detached`. A strip operation returns exactly `C`; stripping alone is not verification.

Unsigned evidence, including `tst`, `dns` and `wit`, travels after `b` in the same line. A joint archival imprint under {{SDPPEVIDENCE}} uses `I` with this binding's `F`. Adding or renewing evidence rewrites the block, not the content.

For all sixteen bindings, including PDF, a recipient MAY append `dns` and a joint `tst` to an existing record after signing. Verify the selected signature against `C` and `F`, preserve the other records and existing evidence, and rebuild a copy with `insert(C,P)` using the updated payload. Enforce the same limits and round-trip checks as for co-signing. If the new block does not fit, report failure and keep the input intact. No separate evidence file or network location for the content is required.

## Outcome mapping {#outcomes}

| Condition | Result |
|---|---|
| Supported structure, no block | Unsigned |
| One canonical block, supported structure, exact reconstruction | Apply core verification to each record |
| Duplicate, misplaced, malformed, oversized, noncanonical or padded block, or failed reconstruction | Invalid |
| Recognizable signature framing, but corruption of the surrounding structure prevents safe extraction or violates a required body check | Invalid |
| Unsupported profile or unavailable parser, without a demonstrated framing violation | Unable to verify |

An unsupported feature (for example, encryption in a PDF) is not proof of tampering. A signature header followed by an invalid HTML body is a demonstrated violation, not an absent signature. Do not perform key discovery for a rejected structure.

# Still Images

## PNG {#png}

**Identifier and detection:** `png`; signature `89 50 4E 47 0D 0A 1A 0A`.

**Profile:** Walk bounded chunks with a big-endian 32-bit length no greater than `7FFFFFFF`, four ASCII letters and CRC-32 over type and data. Require `IHDR` first, valid CRCs throughout and `IEND` last with no trailing bytes. Animated PNG uses the same placement; all animation chunks remain protected.

**Placement and reconstruction:** Immediately before `IEND`, insert a chunk of type `sdPP`, length `N`, data `P` and big-endian CRC-32. Split removes this complete chunk. The lowercase first two letters mark it ancillary and private, the uppercase third respects the reserved bit, and the uppercase final letter marks it unsafe to copy after critical edits.

**Capacity and handling:** `N + 12` octets. Readers can skip the ancillary chunk; editing or animation optimization may discard it. Do not mistake marker bytes inside image data for a chunk.

## JPEG {#jpeg}

**Identifier and detection:** `jpeg`; `FF D8 FF`.

**Profile:** After SOI (`FF D8`), parse the length-delimited markers through the first SOS (`FF DA`). Require a valid marker and an in-bounds big-endian length of at least two including the length field. Exclude stuffed bytes, fill, restart, TEM and nested SOI or EOI before SOS. The leading APP run is the maximal sequence of APP0 through APP15 (`FF E0` through `FF EF`) immediately after SOI, possibly empty. Progressive scans remain protected. This is not a multi-picture offset repair scheme: use detached signatures where insertion would invalidate offsets to other images.

**Placement and reconstruction:** Insert adjacent APP15 segments at the end of that run in `C`, before the first non-APP marker. Each is `FF EF`, a two-octet big-endian length `9 + chunk length`, `SDPP`, NUL, one-octet sequence number, one-octet total segment count, then a chunk of `P`. Number consecutively from one, with the same total in each. Every non-final chunk contains exactly 65526 octets; the last contains 1 to 65526. Split concatenates the chunks in physical order and removes the entire sequence. No sorting, gaps, repeated numbers or other SDPP APP15 segments are allowed.

**Capacity and handling:** At most **16 segments**, not 17. Each costs 11 framing octets. For `k = ceil(N / 65526)`, require `N + 11*k <= 1048576`, hence at most 1048400 payload octets. Decoders typically skip APP15; metadata tools may reorder or remove it. The scan data is never searched for delimiters.

## WebP {#webp}

**Identifier and detection:** `webp`; `RIFF` at zero and `WEBP` at offset eight.

**Profile:** The little-endian 32-bit size at offset four must equal file length minus eight. Walk the complete chunk list including odd-length pads. Require `VP8 ` (final space), `VP8L` or `VP8X` first, with no trailing data.

**Placement and reconstruction:** Append `SDPP`, little-endian 32-bit `N`, `P` and exactly one zero pad if `N` is odd. Set the RIFF size to the new length minus eight. Split removes the final chunk including its pad and restores the RIFF size from the remaining length. No extended-format flags change.

**Capacity and handling:** `8 + N + (N mod 2)` octets, with no RIFF size overflow. Readers can skip unknown chunks; transcoders may remove them. A different padding byte is not another encoding of the block.

## GIF {#gif}

**Identifier and detection:** `gif`; `GIF87a` or `GIF89a`.

**Profile:** Walk the logical screen descriptor, color tables, image descriptors and extension and image sub-blocks through a final trailer `3B`. Require at least one image, complete sub-blocks and no bytes after the trailer. Animations retain every frame and control extension.

**Placement and reconstruction:** Immediately before the trailer insert `21 FF 0B`, `SDPP`, four spaces, `1.0`, and `P` in sub-blocks followed by one zero terminator. Each sub-block begins with a one-octet count; use 255 data octets in each except the last, which carries 1 to 255. Split joins those data octets and removes the entire Application Extension.

**Capacity and handling:** `15 + N + ceil(N / 255)` octets. Readers may skip unknown application extensions and animation tools may remove them. A different partition of the same payload is invalid.

# Video and Audio

## ISO media framing {#iso}

Walk contiguous top-level boxes (atoms) to EOF. Each starts with a big-endian 32-bit total size and four type octets. Size one introduces a big-endian 64-bit total size after the type. Reject size zero (extends to EOF), truncated headers, sizes below the header and overflow. Use a normal eight-octet header for the initial `ftyp` in this profile. Fragmentation is acceptable when every top-level box is bounded; do not change media offsets.

Append one final top-level `uuid` box with a normal 32-bit size `24 + N`, type `uuid`, the binding's 16 UUID octets in displayed order without hyphens, and `P`. Split removes this exact box. No large-size alternative is allowed for the block. Readers can skip unknown user types; remuxing may discard them. A UUID inside media bytes is not a box.

## MP4 {#mp4}

**Identifier and detection:** `mp4`; first box `ftyp` with a four-octet major brand other than `qt  ` (two spaces). Compatible brands do not override the major brand.

**Profile, placement and capacity:** Apply {{iso}} with UUID `79ea1f05-46b7-5b3d-bf65-6fa42ebc3daf`. A non-QuickTime brand selects this container profile, not a claim that any particular codec or track is supported. A fragmented stream without a complete bounded file is unsuitable.

## MOV {#mov}

**Identifier and detection:** `mov`; a first `ftyp` whose major brand is `qt` followed by two spaces. Alternatively, a legacy QuickTime file begins with `wide`, `moov`, `mdat`, `free`, `skip` or `pnot` and contains a top-level `moov`.

**Profile, placement and capacity:** Apply {{iso}} with UUID `7948f0df-1b76-5449-8c0e-fcd2c295a890`. Do not infer QuickTime from an arbitrary leading `free` atom or a filename. Legacy software that rewrites the atom list may invalidate the signature.

## WebM {#webm}

**Identifier and detection:** `webm`; EBML header `1A 45 DF A3` with DocType `webm`, not another Matroska type.

**Profile:** Require a Segment (`18 53 80 67`). Walk bounded EBML headers, Segments and Void elements. Refuse truncated or overflowing element boundaries. An unknown-size Segment must have individually bounded direct children and consume the remaining file.

**Placement and reconstruction:** Append one Void (`EC`) containing `SDPP`, NUL and `P`. With a finite Segment this is a top-level element after the Segment, never inside it. With an unknown-size Segment it is the last direct child. Split removes the entire final Void without changing any existing size. Encode `N + 5` as the shortest finite EBML size: choose the smallest `w` from 1 through 8 with `N + 5 < 2^(7*w) - 1`, set the bit at position `7*w` and write the result in `w` big-endian octets.

**Capacity and handling:** `N + 6 + w` octets. Players skip Void; optimizers may discard it. Never accept an all-ones unknown size for the Void.

## MP3 {#mp3}

**Identifier and detection:** `mp3`; a leading ID3v2 tag, or a `.mp3` filename and raw MPEG Layer III frames at octet zero. A filename or a sync pattern alone is insufficient.

**Profile:** Parse consecutive leading ID3v2.2, 2.3 or 2.4 tags (revision zero, defined flags only), including any declared 2.4 footer. Count at most sixteen tags including the SDPP tag. For automatic signing require at least two complete consecutive Layer III frames immediately after the tags, matching MPEG version and sample rate. Check the eleven sync bits, defined version (1, 2 or 2.5), Layer III, bitrate index 1 through 14, sample-rate index 0 through 2 and non-reserved emphasis. Calculate the next offset, do not scan: frame length is `floor(K * bitrate / sample_rate) + padding`, with bitrate in bits per second, rate in Hz, padding bit zero or one and `K` equal to 144 for MPEG-1 or 72 otherwise. Bitrate and padding may differ between frames. Refuse truncated frames, AAC and isolated plausible headers.

**Placement and reconstruction:** After the existing leading tags insert a complete ID3v2.4 tag: `ID3`, `04 00 00`, synchsafe frame length, then exactly one frame. The frame is `PRIV`, synchsafe body length, `00 00`, then `https://sdpp.net`, NUL and `P`. Each synchsafe length uses four big-endian groups of seven bits, high bit zero in each octet. The tag size excludes its ten-octet header; the frame size excludes its ten-octet header. No padding, footer, extended header or unsynchronization is allowed in this tag. Split removes this final leading tag, leaving earlier tags and audio unchanged.

**Capacity and handling:** `N + 37` octets. The ASCII data, fixed bytes and synchsafe lengths contain no `FF` that might mimic an audio frame. Players may read only the first tag and tag editors may drop the private one.

# Documents

## PDF {#pdf}

**Identifier and detection:** `pdf`; `%PDF-` at octet zero.

**Profile:** The header must begin with `%PDF-1.` or `%PDF-2.` followed by a decimal digit. Require an unambiguous parse under the structural rules of {{PDF17}} or {{PDF20}} without repair. Earlier PDF versions are eligible if they meet this profile. Exclude linearized or encrypted files and files with native PDF digital signatures. Use a detached signature for unsupported files. This placement is not a native PDF signature dictionary.

Before insertion and on both the received and reconstructed files, implementations MUST establish all of the following:

1. The final `startxref` is on its own line outside all objects, streams and cross-reference structures. The final footer consists of that keyword, a valid decimal cross-reference offset and `%%EOF` on successive lines, with at most a final LF or CRLF and no other trailing bytes.
2. The active cross-reference chain is valid. Follow `/Prev` through earlier revisions, rejecting cycles, hybrid references and out-of-bounds offsets. For tables and supported cross-reference streams, check that each ordinary in-use object offset identifies the matching number and generation and the object parses to `endobj`. Check compressed references against their object streams.
3. No objects overlap or are hidden. Outside the recognized structures allow only whitespace, comments and valid earlier revision footers. No interpretation may depend on recovery heuristics.
4. Insertion or removal of the block cannot change the effective object graph, active cross-reference entries, rendering instructions or interpreted content.

**Placement and reconstruction:** Insert one comment block immediately before the validated final `startxref` line. Prefix each line of `P` with `%SDPP ` (one final space), retaining its LF. The block grammar uses ABNF {{RFC5234}} and case-sensitive literals {{RFC7405}}:

~~~
pdf-block   = %s"%SDPP-BEGIN" LF
              1*( %s"%SDPP " record-line LF )
              %s"%SDPP-END" LF
record-line = 1*( %x20-7E )
~~~

No extra lines or whitespace are permitted. Every whitespace-delimited token in the block MUST begin with `%` or contain `=` so no token can be a standalone PDF keyword such as `obj`, `xref`, `trailer` or `stream`. Reject any block that violates this constraint. Split removes the entire adjacent block including its final LF and removes only the prefix from each record to recover `P`. Do not rewrite offsets, cross-references, earlier revisions or existing line endings.

**Capacity and handling:** Count `N`, both delimiter lines and six prefix octets per record against the common limit. Check viewer support for long comment lines. Publishers MUST sign after the last content-changing save or optimization. A later incremental update leaves an earlier block misplaced; it cannot authenticate the new revision. Locate the block from the parsed footer, never by searching streams or matching a suffix alone.

Implementations MUST fail closed under {{outcomes}} if safe placement cannot be established. Bound object traversal and decompression. Parsers MUST NOT execute scripts, remote actions or other active content. Parser differences can expose unsigned revisions {{PDFATTACKS}}. Offer the authenticated reconstructed original rather than assuming all viewers interpret the distributed file identically.

## ZIP and package profile {#office}

Detect a candidate by a local ZIP header (`50 4B 03 04`) at octet zero. Use this strict subset for the three Office formats DOCX, XLSX and PPTX:

1. Require a single-disk, nonempty, unencrypted classic ZIP archive. No ZIP64, Unicode path aliases, self-extracting prefix, gaps, overlaps or trailing data. Require a unique end of central directory (EOCD) followed by exactly its stated comment. Refuse a second EOCD in the comment. The central directory must end at the EOCD and account for every entry.
2. Walk local headers in offset order through the exact start of the directory. Match names, flags, method, CRC and sizes against the directory. Permit stored or raw DEFLATE data only. For the data descriptor flag, allow zero placeholders or matching values in the header and require the exact CRC and sizes in the following 32-bit descriptor, with or without its signature. Reject unknown interpretations or conflicting offsets.
3. Except for `[Content_Types].xml`, require ASCII paths made of letters, digits, period, underscore, tilde, hyphen and `/` between nonempty components. A component cannot end in a period. Reject absolute paths, backslashes, dot segments, percent escapes, alternate names and duplicates including ASCII case variants. Never extract to a filesystem.
4. Require exactly one `[Content_Types].xml` with compressed and expanded lengths each at most 1048576 octets. Bound inflation, consume the complete stream and verify length and CRC-32. Parse UTF-8 XML without DTDs or external entities. Require a `Types` root in `http://schemas.openxmlformats.org/package/2006/content-types`, containing only empty `Default` or `Override` entries in that namespace with `ContentType` and respectively `Extension` or `PartName`. Require nonempty values, unique names ignoring ASCII case, no slash in an extension and one leading slash followed by a canonical path for each override.
5. Require exactly one of the three case-sensitive main part paths below and exactly its matching main override. Compare MIME types ignoring ASCII case. Reject conflicting main types, macro-enabled variants (including DOCM, XLSM and PPTM), VBA parts such as `vbaProject.bin` or `vbaData.xml`, XML-signed packages including `_xmlsignatures`, and content types denoting macros, VBA or digital signatures. A renamed file or a matching path alone is insufficient.

**Placement and reconstruction:** Append `SDPP-BEGIN`, LF, `P`, `SDPP-END`, LF to the existing EOCD comment. Preserve the earlier comment exactly and set the little-endian two-octet comment length to the new total. No delimiter line may occur in the earlier comment or payload. Split removes the suffix and restores the earlier comment length. No ZIP entry or offset changes.

**Capacity and handling:** Earlier comment length plus `20 + N` must not exceed 65535 octets. Office readers generally ignore the comment; editors and repackagers may discard it. An over-capacity package requires a sidecar or a signing failure, never truncated evidence.

## DOCX {#docx}

Use `docx` under {{office}} only for `word/document.xml`. Its required MIME type is the prefix `application/vnd.openxmlformats-officedocument.` followed by `wordprocessingml.document.main+xml`. Templates and macro-enabled documents are not this profile.

## XLSX {#xlsx}

Use `xlsx` under {{office}} only for `xl/workbook.xml`. Append `spreadsheetml.sheet.main+xml` to the same MIME prefix. A binary workbook is not this profile. The signature does not authenticate recalculation results.

## PPTX {#pptx}

Use `pptx` under {{office}} only for `ppt/presentation.xml`. Append `presentationml.presentation.main+xml` to the same MIME prefix. Slide shows with another main content type are not this profile. Linked media is not authenticated.

# Text Formats

Require UTF-8 and reject NUL. Do not change original line endings or whitespace. Prefer detached signatures for JavaScript, CSS and JSON; embedding in those three formats SHOULD require an explicit choice. Lexical checks below are not general syntax validators or permission to execute the content.

## HTML {#html-binding}

Signers MUST use a sidecar if UTF-8 decoding of the original document is uncertain, if a declaration would conflict with the new BOM, or if the application depends on reading the original source. As a conservative signing check for input without a BOM, the reference tools check the first 1024 octets for ASCII case-insensitive `charset` assignments. They decline embedding on a value other than `utf-8` or `utf8`, or on non-ASCII input without such an assignment. This is a rejection heuristic, not a test of the HTML parser state or server-supplied encoding. Publishers must also check the actual delivery settings.

**Identifier and detection:** `html`; `.html` or `.htm`, or the prefix below.

**Profile:** `C` is the original complete document. Let `BOM` be `EF BB BF`. Remove one initial BOM if present to obtain `body`; use ASCII flag `1` if removed, otherwise `0`. Refuse a second initial BOM or a body containing the literal `<!--SDPP-HTML1:`. Ignoring leading and trailing HTML whitespace (`09`, `0A`, `0C`, `0D`, `20`) for this check only, require a body beginning with `<!doctype html` or `<html` and ending with `</html>` (ASCII case-insensitive). This is not an HTML validator.

**Placement and reconstruction:** Insert exactly this header at octet zero:

~~~
BOM || ASCII("<!--SDPP-HTML1:") || flag || ASCII(":") ||
ASCII(Base64(P)) || ASCII("-->") || body
~~~

Use canonical padded standard Base64 {{RFC4648}} without whitespace. Split restores `BOM` before the body only for flag `1`. A missing BOM, misplaced or repeated marker, unknown flag, empty payload, extra whitespace, alternate Base64, nonzero pad bits or failed body check after a recognized header is Invalid. A changed flag changes `C` and fails the digest check. A trailing signature comment is not a block.

**Capacity and handling:** Count all header octets including the Base64 expansion, less the original BOM if present. The mandatory signed-file BOM forces UTF-8 in HTML browsers even when a `meta` declaration says otherwise. This can change rendering; use detached signatures for conflicting declarations. Because Base64 contains no hyphen the payload cannot close the comment. The prefix precedes the doctype; scripts can still observe it.

## JavaScript {#js}

**Identifier and detection:** `js`; `.js`, `.mjs` or `.cjs`, or the terminal block below.

**Profile:** Nonempty UTF-8, optional initial BOM and hashbang preserved. Apply the same lexical boundary check to scripts and modules. Skip whitespace, line comments through the next CR, LF, U+2028 or U+2029, and closed block comments. Track quoted strings, backslash escapes including continued lines, templates and nested template expressions with balanced interpolation braces. Reject an unterminated quote, escape, template, interpolation, regular expression or block comment.

Recognize comments before considering a slash as an operator. Start in expression-start state. Set that state after division, an opening delimiter, a closing brace, a separator or operator in `,;:=!?&|^~+-*%<>`, a control parenthesis closing `if`, `while`, `for` or `with`, or any of `return`, `case`, `throw`, `in`, `of`, `typeof`, `void`, `delete`, `new`, `yield`, `await`, `else`, `do`, `export`, `default`. Keep the previous state across whitespace, comments, `++` and `--`. Other words, literals, closing brackets and ordinary closing parentheses end an expression. At expression start, scan a slash as a regular expression through its unescaped closing slash outside character classes, without line breaks, then its flags. Otherwise consume division or division-assignment. If a safe comment boundary cannot be established, decline embedding.

**Placement and reconstruction:** Append LF, `//SDPP-BEGIN`, LF, then `//SDPP ` (one final space) and each original record line including LF, followed by `//SDPP-END` and LF. Split removes this complete suffix including its first LF, undoing the per-line prefixes. Reserve the begin marker at line start.

**Capacity and handling:** Count the entire suffix including seven prefix octets per line. JavaScript engines ignore line comments at a safe boundary, but source-map directives, source-sensitive code and minifiers may not preserve behavior or bytes.

## CSS {#css}

**Identifier and detection:** `css`; `.css` or the terminal comment below.

**Profile:** Nonempty UTF-8 with optional leading BOM. Preserve any initial `@charset` declaration; use a sidecar when the consuming decoder is not UTF-8. Skip closed CSS comments and single- or double-quoted strings. Skip the next character on backslash (CRLF together in a string); reject dangling escapes and unescaped line breaks in strings. Outside those constructs count braces and parentheses separately, never negative, both zero at EOF. Refuse unterminated strings and comments.

**Placement and reconstruction:** Append this suffix:

~~~
<CODE BEGINS>
LF || ASCII("/*SDPP-BEGIN") || LF || P || ASCII("SDPP-END*/") || LF
<CODE ENDS>
~~~

Split removes the entire suffix including its leading LF. Refuse an existing begin marker or either comment delimiter within `P`.

**Capacity and handling:** Count all bytes of the added comment and separating LFs. CSS parsers normally ignore comments but optimizers strip them. An early closing delimiter would expose unauthenticated styles.

## JSON {#json}

**Identifier and detection:** `json`; `.json` or an object with the reserved top-level member `$sdpp`.

**Profile:** Require one UTF-8 {{RFC8259}} object, no BOM, comments, trailing commas, duplicate member names at any depth after string decoding, or unpaired surrogates. Bound nesting to 256 levels. `C` cannot already contain a top-level `$sdpp`.

**Placement and reconstruction:** For a nonempty object, insert a comma immediately after its last value, before any trailing whitespace, followed by `"$sdpp":[` and the record strings separated by single commas, then `]`. For an empty object insert immediately before the closing brace with no leading comma. Each string is the line without LF surrounded by double quotes. No added whitespace, escapes, double quote or backslash within a record is allowed. Split requires the member last and its array nonempty, restores LF after each record and removes only the inserted bytes, including the comma when used.

**Capacity and handling:** Count the entire added member and any comma. The unsigned member is visible to consumers and can break strict schemas. Use only where consumers reserve and ignore it or process verified `C`. Reformatting or sorting object keys can invalidate the signature.

# Security Considerations

Authenticate the file bytes only, not external resources, script output or a rendered view. Use a sidecar when a page depends on its first DOM node or reads its own source. A signature does not make code, links, macros or active documents safe. Do not render or execute untrusted content while parsing. Bound time, recursion, integer arithmetic, memory and decompression. A successful round trip is necessary but not sufficient: a parser that overlooks an alternative interpretation can reproduce the same unsafe file. Avoid ambiguous containers and use the detached binding when in doubt.

# Compatibility and Measurement Plan

HTML files with the retired trailing-comment scheme (software 0.5.1 and earlier) have no recognized prefix and are Unsigned under this binding; sign the reviewed original again or use a sidecar. Do not run an old scanner as fallback.

Measure acceptance, exact reconstruction, playback and rendering across independent readers, editors and operating systems. Include empty, partial and oversized blocks, misplaced markers, altered lengths, mismatched identifiers, old HTML comments, Office path and manifest ambiguities, isolated audio sync words and ambiguous files. For PDF include cross-reference tables and streams, object streams, incremental revisions, false markers within streams, long comment lines and excluded features. Compare independent implementations against shared vectors; verify that reinsertion reproduces the distributed bytes or fails cleanly.

# IANA Considerations

{{SDPPCORE}} requests the binding identifier registry and its initial allocations. This document requests no separate registry.

--- back

# Changes since -04

Uses the existing JSON binding for a witness copy of the core -06 publisher record. The embedded signature identifies the witness, not the publisher. Updates the evidence reference to -05. Binding formats and signing inputs are unchanged.

# Changes since -03

Updates the normative core reference to revision -05 and the evidence reference to revision -04. The embedded bindings are unchanged.

# Constants

The MOV and MP4 UUIDs are version 5 UUIDs in the URL namespace for `https://sdpp.net/bindings/mov` and `https://sdpp.net/bindings/mp4`, respectively. These names and the MP3 owner are identifiers, not retrieval instructions. The binding sections specify the exact bytes, including case, spaces and NUL terminators.

# Test Vectors

See `sdpp-embedded-vectors-00.json` {{SDPPVECTORS}} for all sixteen bindings. The `pdf` cases are also available as `sdpp-pdf-vectors-00.json`. For each positive case check `C` against the unsigned sample, `P` against the records, exact reconstruction and verification with the indicated binding and simulated key answer. For negatives compare the outcome under {{outcomes}} before treating any records as authorized.
