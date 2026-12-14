---
title: "Simple Domain Provenance Protocol (SDPP): Experimental PDF Signature Binding"
abbrev: "SDPP-PDF"
docname: draft-lavista-sdpp-pdf-00
category: exp
ipr: trust200902
submissiontype: IETF
date: 2026-12-13
workgroup: Individual Submission
pi: [toc, sortrefs, symrefs]
author:
  - name: Juan Lavista Ferres
    ins: J. Lavista Ferres
normative:
  RFC2119:
  RFC8174:
  RFC5234:
  RFC7405:
  SDPPCORE:
    title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-00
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
--- abstract

This document describes an experimental binding for carrying Simple Domain Provenance Protocol (SDPP) signatures inside a PDF file, without requiring an additional sidecar. The SDPP core specification defines domain identity, cryptographic signing, and key authorization through DNS and, for unsigned delegations, publisher HTTPS. This document specifies only the protected PDF bytes, signature framing, and extraction requirements. The proposed comment-based placement requires broad PDF interoperability and adversarial security evaluation. It is intended for experimentation, not production assurance.

--- middle

# Introduction

For ordinary recipients, the desired experience is one downloadable PDF that remains readable in existing PDF viewers and contains domain authentication information. That signature should survive an unmodified file copy, email attachment, or download without extra files or manual action.

SDPP core {{SDPPCORE}} does not define PDF-specific interpretation rules. This document defines a candidate embedded PDF format binding. It MUST NOT introduce new domain identities, public key discovery methods, signature algorithms, or verification policies. Those belong to SDPP core.

# Requirements Language

{::boilerplate bcp14-tagged}

# Scope and Experimental Status

The binding identifier is exactly `pdf`, whose ASCII bytes are used in the SDPP core signing input. The protected bytes `C` are a reconstructed PDF produced by removing the single, designated SDPP block from the distributed file. No rendering, text extraction, object recompression, or file canonicalization is allowed.

This specification is **experimental**. It currently excludes linearized PDFs, encrypted PDFs, PDFs with existing native digital signatures, damaged PDFs requiring repair, and any document whose unambiguous structure cannot be established. These restrictions are not acceptable as a long-term universal PDF solution; their actual impact must be measured.

The detached `detached` binding defined by SDPP core {{SDPPCORE}} remains an interoperable fallback for unsupported files, but it requires a separate signature file and is therefore **not** a substitute for the flagship one-PDF experience.

# Signature Storage Proposal

A signer inserts exactly one comment block directly before the final `startxref` keyword in a structurally supported PDF. The block contains one or more SDPP records, one per line (version 1 records are canonical single lines; see {{SDPPCORE}}). For illustration:

~~~
%SDPP-BEGIN
%SDPP v=1; a=mldsa87; d=example.org; s=key1; p=BASE64_PUBLIC_KEY;
      t=1795284000; bh=BASE64_DIGEST; b=BASE64_SIGNATURE
%SDPP-END
startxref
~~~

The shown Base64 fields are placeholders; the example is **not** a valid signed document. The record line is wrapped for display; in a file it is a single line. In the actual format:

* The block starts with the exact ASCII line `%SDPP-BEGIN` followed by LF (`0x0A`).
* Each record is prefixed with `%SDPP ` and ends in LF. The core record, including any inline unsigned evidence fields (`tst`, `dns`, `kh`, or future evidence fields, up to 8 total), is at most 131072 printable ASCII octets, excluding the prefix and LF.
* The block ends with the exact line `%SDPP-END` followed by LF.
* The block contains between 1 and 16 records. A second SDPP block is prohibited.
* The block, including its delimiter lines, counts toward the core limit of 1048576 octets of SDPP data per file.
* The signed representation preserves every non-SDPP octet of the original file exactly; no cross-reference or object offsets are rewritten.

The block's delimiters and the exact removal rule are part of the binding. Records use the SDPP core signing input with `F = pdf`. Optional unsigned evidence (`tst` RFC 3161 timestamps, a `dns` archived DNSSEC chain, and/or a `kh` key-history pointer) follows `b` on that same comment line, not in a second block. A bare timestamp covers the decoded PDF-binding signature; a joint archival timestamp covers the `SDPP-DNSSEC1` imprint over `I` (with `F = pdf`), `b`, and `dns`. Neither unsigned evidence nor its delimiter enters the publisher signing input. The core version envelope and per-record unsupported-version handling apply.

## Supported PDF structural profile

Before signing, an implementation MUST establish that:

1. The input conforms to a supported interpretation of {{PDF17}} or {{PDF20}} and can be parsed without repair.
2. The final `startxref` appears on its own line outside every PDF object, content stream, and cross-reference structure, with a valid cross-reference offset and valid active revision chain.
3. The final trailer is unambiguous and ends with `startxref`, a decimal offset, and `%%EOF`, each in the expected line layout, optionally followed by an existing final LF or CRLF and no other trailing bytes.
4. Inserting a PDF comment at that position cannot change the effective object graph, active cross-reference entries, document rendering instructions, or interpreted content.
5. Neither the PDF's actual parser state nor its revision history depends on recovery heuristics, overlapping objects, or ambiguous offsets.

An implementation unable to establish these properties MUST reject the input as **unsupported**, not silently rewrite it or claim successful embedded authentication. These checks need a well-tested PDF parser or validator. A superficial search for the last `startxref` string or a regular expression over the end of the file is insufficient.

A file with existing standard PDF digital signatures is excluded because inserting bytes may change its existing signed byte ranges or signature validation. This document does not define an Adobe Acrobat-compatible native signature dictionary.

# Signing

A publisher signing an eligible PDF:

1. Validates the unsigned original and establishes the unique insertion location before the final `startxref`.
2. Defines `C` as **all** the original PDF's bytes and `F = pdf`.
3. Performs the normal SDPP core signing procedure over `C`.
4. Encodes the resulting record inside the comment block without altering any other original bytes.
5. Confirms that removing the block yields a file byte-for-byte identical to `C`, and that both the unsigned and embedded forms parse without repair under the supported profile.

When adding an independent second domain signature, the signer extracts `C` from the existing valid block, appends one new canonical record inside the **same** block, and repeats the validation. The signatures are over identical `C`. The protocol does not prove that no other signatures were stripped before distribution.

# Verification and Authenticated Viewing

A verifier MUST locate the **one** designated SDPP block from the validated final `startxref` structure. It MUST NOT search the whole file for arbitrary `%SDPP-BEGIN` substrings and remove whichever it finds. It MUST reject duplicate candidate blocks, malformed block framing, or an unsupported PDF structure.

A verifier then:

1. Removes the entire block, including its final LF, leaving every other byte unchanged; the result is `C`.
2. Confirms that `C` has the same valid supported PDF structure and that insertion/removal cannot change the active object graph or effective PDF content.
3. Computes SHA-512(`C`) and performs SDPP core verification with `F = pdf`, independently for each record.
4. Reports each signing domain and its core authorization path: matching DNSSEC-authenticated TXT, or matching TXT and publisher HTTPS for a confirmed unsigned delegation. An embedded key or optional timestamp cannot authorize a domain or override full revocation. Report trusted time separately. Verification is not proof that the PDF is safe, correct, or identically rendered by every PDF viewer.

A verifier SHOULD provide a **view or save authenticated original** action that uses the reconstructed, cryptographically authenticated `C`, instead of an untrusted interpretation of the signed file. This is a user-interface safeguard and requires no extra user action for cryptographic verification.

An appended PDF incremental update after the designated block MUST NOT be considered authenticated by a signature covering an earlier revision. The verifier MUST reject structural circumstances that make the current interpreted document depend on bytes excluded from `C`.

# Security Considerations

PDF is a flexible container with multiple parser implementations, incremental updates, embedded actions, streams, and repaired malformed files. Cryptographically validating some bytes is insufficient if an application can display an unsigned revision. Previous research has demonstrated attacks exploiting PDF signature validation and interpretation differences {{PDFATTACKS}}.

Accordingly, the primary security condition for this embedding is **no unsigned interpretation-changing data**. The comment-block approach attempts to exclude only a syntax region that is inert to a conforming parser, but this assumption requires substantial adversarial testing. A verifier MUST fail closed if the safe insertion/extraction condition cannot be established.

PDF parsers used in verification MUST NOT execute embedded scripts, remote actions, or active content. Malicious input may exhaust memory or CPU; bound file size, object traversal, decompression, and parser recursion. SDPP validates domain-linked bytes, not viewer safety or semantic equivalence across viewers.

The publisher's signing pipeline MUST sign after the last content-changing PDF processing stage. A subsequent PDF save or optimization may remove metadata or change bytes and invalidate the signature. Unmodified file copying preserves the embedded record.

# Compatibility and Measurement Plan

This proposal MUST be treated as provisional until the following experiments are complete:

* Test a representative corpus of PDF 1.7 and PDF 2.0 files, including xref tables, xref streams, incremental revisions, object streams, linearized PDFs, encrypted PDFs, and native signatures.
* Verify identical original-byte reconstruction, active-object interpretation, and content rendering across independent implementations (for example, Acrobat, Chrome/Edge PDF viewers, PDF.js, Apple Preview, MuPDF, and Poppler).
* Run malformed-file and malicious-revision tests, including trailing garbage, duplicate blocks, marker bytes inside streams, forged xref targets, and append-only modifications.
* Check that viewers and PDF tools accept long comment lines: post-quantum records are about 7 to 10 KB, and up to 128 KiB with timestamps.
* Measure the percentage of common PDFs accepted without rewriting and the implementation effort required for secure verification.
* Compare the comment-block method with a profile of existing ISO PDF signature dictionaries or other safe embedded structures. Prefer the mechanism that achieves equivalent security and compatibility at the lowest deployment and implementation cost.

Synthetic interoperability testing alone is insufficient to establish production readiness. The embedding mechanism can be reconsidered on the basis of security and interoperability evidence without modifying the SDPP core. If it is not practical to make one-file SDPP-PDF both safe and interoperable across major PDF readers, the limitations MUST be stated explicitly and never hidden by the verification interface.

# IANA Considerations

This binding defines the literal core binding identifier `pdf` and requests no DNS name, cryptographic suite, or other IANA allocation. Any future binding name coordination belongs to the SDPP core or a subsequent document, not to publisher configuration.

--- back

# PDF Comment Block Grammar

The ABNF uses {{RFC5234}} and case-sensitive literals {{RFC7405}}. `record-line` must also conform to the SDPP core version envelope (`versioned-record`), with version 1 records conforming to the full SDPP core record syntax and semantic checks.

~~~
pdf-block = %s"%SDPP-BEGIN" LF
            1*16( %s"%SDPP " record-line LF )
            %s"%SDPP-END" LF
record-line = 1*131072( %x20-7E )
~~~

This grammar alone does not establish that the block is safely positioned in a valid PDF. Structural requirements in the body are mandatory. No arbitrary whitespace or additional comment lines are allowed inside a block.
