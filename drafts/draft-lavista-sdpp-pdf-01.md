---
title: "Simple Domain Provenance Protocol (SDPP): Experimental PDF Signature Binding"
abbrev: "SDPP-PDF"
docname: draft-lavista-sdpp-pdf-01
category: exp
ipr: trust200902
submissiontype: IETF
date: 2026-12-22
workgroup: Individual Submission
pi: [toc, sortrefs, symrefs]
author:
  - name: Juan Lavista Ferres
    ins: J. Lavista Ferres
normative:
  RFC5234:
  RFC7405:
  SDPPCORE:
    title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-01
  SDPPEMB:
    title: "Simple Domain Provenance Protocol (SDPP): Experimental Embedded Signature Bindings"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-embedded-01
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
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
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

This document describes an experimental binding for carrying Simple Domain Provenance Protocol (SDPP) signatures inside a PDF file, without requiring an additional sidecar. The SDPP core specification defines domain identity, cryptographic signing, and key authorization through DNSSEC or three independent resolvers for proven unsigned delegations. This document specifies only the protected PDF bytes, signature framing, and extraction requirements. The proposed comment-based placement requires broad PDF interoperability and adversarial security evaluation. It is intended for experimentation, not production assurance.

--- middle

# Introduction

For ordinary recipients, the desired experience is one downloadable PDF that remains readable in existing PDF viewers and contains domain authentication information. That signature should survive an unmodified file copy, email attachment, or download without extra files or manual action.

SDPP core {{SDPPCORE}} does not define PDF-specific interpretation rules. This document defines a candidate embedded PDF format binding. It MUST NOT introduce new domain identities, public key discovery methods, signature algorithms, or verification policies. Those belong to SDPP core.

# Requirements Language

{::boilerplate bcp14-tagged}

# Scope and Experimental Status

The identifier `pdf` is registered by {{SDPPCORE}}. Implementations claiming PDF conformance MUST apply the common embedded procedures, limits, detection, reconstruction and outcome mapping of {{SDPPEMB}} plus this PDF profile. Identify a candidate by `%PDF-` at byte zero, not by its filename.

This specification is **experimental**. It currently excludes linearized PDFs, encrypted PDFs, PDFs with existing native digital signatures, damaged PDFs requiring repair, and any document whose unambiguous structure cannot be established. These restrictions are not acceptable as a long-term universal PDF solution; their actual impact must be measured.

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
* Each payload line receives the prefix `%SDPP `, retaining its LF.
* The block ends with the exact line `%SDPP-END` followed by LF.

For `insert`, prepend the encoded block to the final `startxref` line. For `split`, remove the entire adjacent block including its final LF and remove just the prefix from each record to recover the payload. Do not rewrite offsets, cross-references, existing line endings or earlier revisions. Every whitespace-delimited token in the block MUST begin with `%` or contain `=`. Thus no token can be a standalone `obj`, `xref`, `trailer` or `stream` keyword. Reject any block that violates this constraint, including a future record syntax that is unsafe here.

## Supported PDF structural profile

Before signing, an implementation MUST establish that:

1. The input conforms to a supported interpretation of {{PDF17}} or {{PDF20}} and can be parsed without repair.
2. The final `startxref` appears on its own line outside every PDF object, content stream, and cross-reference structure, with a valid cross-reference offset and valid active revision chain.
3. The final trailer is unambiguous and ends with `startxref`, a decimal offset, and `%%EOF`, each in the expected line layout, optionally followed by an existing final LF or CRLF and no other trailing bytes.
4. Inserting a PDF comment at that position cannot change the effective object graph, active cross-reference entries, document rendering instructions, or interpreted content.
5. Neither the PDF's actual parser state nor its revision history depends on recovery heuristics, overlapping objects, or ambiguous offsets.

An implementation unable to establish these properties MUST reject the input as **unsupported**, not silently rewrite it or claim successful embedded authentication. These checks need a well-tested PDF parser or validator. A superficial search for the last `startxref` string or a regular expression over the end of the file is insufficient.

A file with existing standard PDF digital signatures is excluded because inserting bytes may change its existing signed byte ranges or signature validation. This document does not define an Adobe Acrobat-compatible native signature dictionary.

Walk the active cross-reference chain, including earlier revisions via `/Prev`, rejecting cycles, hybrid-reference structures and out-of-bounds offsets. For classic cross-reference tables and supported cross-reference streams, check that every ordinary in-use object offset identifies the matching number and generation and parses to `endobj`; check compressed references against their object streams. Reject overlaps and hidden objects. Outside the recognized structures allow only whitespace, comments and valid earlier revision footers. Check both the received file and reconstructed PDF without repair.

# Authenticated Viewing

Locate the block from the validated final footer, never from bytes in a stream. A later incremental update leaves any earlier block misplaced; it cannot authenticate the current revision. Offer to view or save the authenticated reconstructed original, rather than assuming every PDF viewer interprets the distributed bytes the same way.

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

No additional registration is requested.

--- back

# PDF Comment Block Grammar

The ABNF uses {{RFC5234}} and case-sensitive literals {{RFC7405}}. The record and size limits in {{SDPPCORE}} and {{SDPPEMB}} apply in addition to this placement grammar.

~~~
pdf-block = %s"%SDPP-BEGIN" LF
            1*( %s"%SDPP " record-line LF )
            %s"%SDPP-END" LF
record-line = 1*( %x20-7E )
~~~

This grammar alone does not establish that the block is safely positioned in a valid PDF. Structural requirements in the body are mandatory. No arbitrary whitespace or additional comment lines are allowed inside a block.

# Test Vectors

Use `sdpp-pdf-vectors-00.json`, the `pdf` subset of `sdpp-embedded-vectors-00.json` {{SDPPVECTORS}}. Check reconstruction against the unsigned PDF as well as the outcome. A correct footer alone does not establish profile compliance.
