---
title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
abbrev: "SDPP Core"
docname: draft-lavista-sdpp-00
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-12-13
workgroup: Individual Submission
pi: [toc, sortrefs, symrefs]
author:
  - name: Juan Lavista Ferres
    ins: J. Lavista Ferres
normative:
  RFC6376:
  RFC3161:
  RFC5816:
  RFC5652:
  RFC5280:
  RFC4648:
  RFC5234:
  RFC7405:
  RFC1034:
  RFC1035:
  RFC1982:
  RFC5890:
  RFC5891:
  RFC3986:
  RFC4033:
  RFC4034:
  RFC4035:
  RFC5155:
  RFC6840:
  RFC8484:
  RFC9499:
  RFC9718:
  RFC9904:
  RFC8552:
  RFC9110:
  RFC9525:
  RFC8615:
  RFC8126:
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "204"
    target: https://doi.org/10.6028/NIST.FIPS.204
  FIPS180-4:
    title: Secure Hash Standard (SHS)
    author:
      - org: National Institute of Standards and Technology
    date: 2015-08
    target: https://doi.org/10.6028/NIST.FIPS.180-4
informative:
  RFC4998:
  RFC5958:
  RFC7480:
  RFC7929:
  RFC8018:
  RFC8767:
  RFC8792:
  RFC8932:
  RFC9082:
  RFC9083:
  RFC9102:
  RFC9162:
  RFC9224:
  RFC9421:
  RFC9530:
  RFC9881:
  RFC9882:
  CNSA2:
    title: Announcing the Commercial National Security Algorithm Suite 2.0
    author:
      - org: National Security Agency
    date: 2022-09
    target: https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
  CABFBR:
    title: Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates
    author:
      - org: CA/Browser Forum
    target: https://cabforum.org/working-groups/server/baseline-requirements/requirements/
  C2PA:
    title: C2PA Technical Specification
    author:
      - org: Coalition for Content Provenance and Authenticity
    target: https://spec.c2pa.org/
  PSL:
    title: Public Suffix List
    author:
      - org: Mozilla Foundation
    target: https://publicsuffix.org/
  SDPPPDF:
    title: "Simple Domain Provenance Protocol (SDPP): Experimental PDF Signature Binding"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-pdf-00
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
  SignedExchanges:
    title: Signed HTTP Exchanges
    author:
      - name: Jeffrey Yasskin
    target: https://wicg.github.io/webpackage/draft-yasskin-http-origin-signed-responses.html
  SIGSUM:
    title: Sigsum documentation
    author:
      - org: Sigsum project
    target: https://www.sigsum.org/docs/
--- abstract

Simple Domain Provenance Protocol (SDPP) associates exact file bytes with a signing domain using post-quantum signatures. Each signature record carries an ML-DSA public key and names its algorithm. The signing domain publishes a short selector-specific DNS TXT record containing the algorithm, a SHA-512 fingerprint of that key, and an optional retirement cutoff (`na`). A DNSSEC-authenticated answer needs no publisher HTTPS lookup. For a confirmed unsigned delegation, the same line must also be served from a fixed HTTPS location on the signing domain. An unknown or failed DNSSEC validation is not an unsigned delegation. Browser verifiers query a configured validating resolver using authenticated DNS-over-HTTPS (DoH) and check the file locally. Optional RFC 3161 tokens in the same record can independently establish when the signature already existed and can be renewed; together with an optional inline DNSSEC validation chain (`dns`), a joint RFC 3161 token can also preserve historical, offline-verifiable DNSSEC corroboration reported separately from live verification without overriding live revocation. An optional key history lets a domain publish a signed, hash-chained record of its key changes whose hashes are recorded in a public transparency log, which shows since when its keys have been on public record. To help expose lookalike domains, verifiers can also show when the signing domain was registered. Both are informational and never change a verification result. SDPP does not establish truthfulness, original authorship, AI generation, or editing history. This document defines the core protocol, the signature algorithm registry, optional archival DNSSEC evidence, the optional key history, and the detached binding.

--- middle

# Introduction

HTTPS authenticates a connection to a server, but that connection's authentication does not ordinarily travel with a downloaded PDF, image, or other file. A recipient of a copy may wish to know whether a recognizable Internet domain signed the exact content.

DKIM {{RFC6376}} already provides a practical architecture for associating a signature with a domain through a public key published in DNS. SDPP applies the same narrow idea to portable web content. **SDPP should be to web content what DKIM is to email.**

Signed files can be kept for decades. A signature algorithm that a future quantum computer could break would allow forgeries that are indistinguishable from authentic files. SDPP therefore uses the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) {{FIPS204}} from its first version. Because ML-DSA public keys are too large for a convenient DNS TXT record, DNS carries a SHA-512 fingerprint of the key, and the full key travels in each signature record.

SDPP does not establish that a document is true or that a domain originally created it. It establishes that the protected bytes match a signature verifiable using a key authorized for the stated domain, subject to the stated DNS assurance and key-lifecycle limitations.

# Requirements Language

{::boilerplate bcp14-tagged}

# Design Principles and Non-Goals

The protocol is governed by four principles:

1. **DKIM for web content:** SDPP should be to web content what DKIM is to email.
2. **Adoption first:** Success is measured by how little effort it takes for millions of websites to authenticate their content, not by the number of provenance problems addressed.
3. **Reuse first:** Whenever DKIM has solved a problem SDPP needs to solve, reuse its approach unless there is a compelling reason not to.
4. **Infrastructure absorbs complexity:** Complexity belongs in infrastructure, not publisher or recipient workflows.

Every publisher publishes one DNS TXT record per selector; only publishers using an unsigned delegation also serve the same line as a static HTTPS file. Recipients need neither an account nor an upload service. Neither the file's own key nor control of a website alone authorizes a key. The SDPP signing key is not the TLS certificate key.

SDPP intentionally excludes proof of original authorship, content truthfulness, identity of an individual author, AI-generated content labels, transformation histories, perceptual matching, watermarking, mandatory trusted timestamps, centralized trust lists, and a domain signing policy. A missing signature is not proof of falsity. The initial protocol does not define authentication of dynamic browser-rendered pages or their external dependencies.

# Model and Terminology

**Signing domain** (`d`): the Internet DNS domain whose signing key is named in the signature, not necessarily the hostname serving the file.

**Selector** (`s`): a name identifying a particular public key for that signing domain.

**Protected bytes** (`C`): the exact sequence of octets defined by a file-format binding as the content to authenticate.

**Binding identifier** (`F`): an ASCII label identifying the rules used to obtain `C` and extract the SDPP records.

**Signature record**: a canonical signed statement containing the algorithm, domain, selector, public key, claimed time and content hash, followed by its signature and optional bounded unsigned evidence fields (such as RFC 3161 timestamps and an archived DNSSEC chain).

**Key record**: the line `v=SDPP1; a=...; ph=...` (with an optional `; na=...` retirement cutoff on non-revoked keys) published in DNS, and for unsigned delegations also over HTTPS, that names the algorithm and commits to the authorized public key.

**Archived DNSSEC evidence**: an optional self-contained uncompressed DNSSEC validation chain (`dns`) carried in the unsigned evidence tail and bound to the signature record by a joint RFC 3161 timestamp. It offers historical corroboration and is reported separately from live verification.

**Key history**: an optional append-only sequence of signed, hash-chained entries in which a signing domain records the addition, retirement, and revocation of its keys (see {{key-history}}). It is informational and never changes a verification result.

**Registrable domain**: the public suffix of a domain name in the ICANN section of the Public Suffix List {{PSL}}, plus the label to its left; for `www.example.co.uk`, it is `example.co.uk` (see {{lookalike}}).

**Publisher**: an entity authorized by the signing domain to sign content. A CDN or publishing pipeline can be its signing agent.

**Verifier**: an implementation that checks the content hash and signature locally using the enclosed public key, then checks whether the signing domain authorizes that key.

**Key-authorization path**: either a DNSSEC-authenticated key record, or a key record under a confirmed unsigned delegation corroborated by an identical line from the signing domain's HTTPS location.

**Trusted resolver**: a DNSSEC-validating recursive resolver selected by the verifier's application or local configuration, not by document contents. For a browser-hosted verifier, its identity and the client-to-resolver connection are authenticated using DoH over HTTPS.

A successful SDPP result is associated with the specific value of `d`. A verifier MUST NOT infer a different publisher from the delivery URL, filename, document appearance, or a parent/sibling domain.

# Signature Algorithms

Each signature record and each key record names its signature algorithm in the `a` tag. This document defines two algorithms, both pure ML-DSA as specified in {{FIPS204}}, and creates a registry for future ones (see {{iana}}):

| Name | Algorithm | Public key | Signature |
|---|---|---|---|
| `mldsa65` | ML-DSA-65 (pure) | 1952 octets | 3309 octets |
| `mldsa87` | ML-DSA-87 (pure) | 2592 octets | 4627 octets |

Verifiers MUST support both `mldsa65` and `mldsa87`. Signing tools SHOULD default to `mldsa87`. A publisher chooses the algorithm per key; one selector names exactly one key and therefore exactly one algorithm. There is no negotiation: the algorithm in the key record MUST equal the algorithm in the signature record, and the key record commits to the exact public key.

The signature is computed with the pure ML-DSA signing algorithm (ML-DSA.Sign, Algorithm 2 of {{FIPS204}}) over the SDPP signing input with an **empty context string**. HashML-DSA (pre-hash ML-DSA) MUST NOT be used. Signers SHOULD use the default hedged (randomized) variant; the deterministic variant is permitted and is used for reproducible test vectors. Verifiers use ML-DSA.Verify (Algorithm 3) with an empty context string. Domain separation is provided by the signing input (see {{signing-input}}) instead of the context string, because several deployed ML-DSA libraries omit context-string parameters.

A verifier MAY apply a local policy that refuses an algorithm, for example a profile that accepts only `mldsa87` in line with {{CNSA2}}. A record refused by local policy is **Unable to verify**, with the policy identified as the reason; it MUST NOT be reported as Invalid. A verifier MUST report which algorithm verified each signature.

A well-formed `a` value that the verifier does not implement yields **Unable to verify** without any lookup. It MUST NOT be reported as Invalid, so that new algorithms can be registered without making existing verifiers report forgeries.

Binary fields are encoded using canonical, padded Base64 with the standard alphabet {{RFC4648}}. Whitespace, nonzero unused pad bits, incorrect padding, and alternate Base64 alphabets MUST be rejected.

All SDPP-defined hashes in this version (content digests, key fingerprints, and timestamp imprint inputs) are SHA-512 {{FIPS180-4}}.

# Signature Record

The following is a **schematic** record; the placeholder fields are not valid Base64. The line break is added for display; a record is always a single line.

~~~
v=1; a=mldsa87; d=example.org; s=key1; p=BASE64_PUBLIC_KEY;
 t=1795284000; bh=BASE64_DIGEST; b=BASE64_SIGNATURE
~~~

The order, tag spelling, punctuation, spaces, and encodings are fixed by version 1. Fields are separated by `; ` (semicolon followed by one ASCII SP); no other whitespace, line folding, or trailing semicolon is allowed. An optional `u` appears between `t` and `bh`. After the complete `b` value, a signer or archive MAY append up to eight unsigned evidence fields (`; <name>=<value>`) on the **same line**, including at most four `tst` fields and at most one `dns` field. Unknown, duplicate, or out-of-order fields inside the signed portion are invalid. The names `v`, `a`, `d`, `s`, `p`, `t`, `u`, `bh` and `b` are reserved for the signed portion and MUST NOT appear as evidence names. In the unsigned evidence tail after `b`, `tst` MAY repeat up to four times, `dns` MAY appear at most once, `kh` ({{kh-evidence}}) SHOULD appear at most once, and unknown field names matching `ev-name` in {{abnf}} MUST be validated against `evidence-value` and the line size limit and ignored without altering `R` or `I` or causing verification failure.

| Tag | Meaning | Presence |
|---|---|---|
| `v` | Protocol version, exactly `1` | Required |
| `a` | Signature algorithm name from the registry (see {{iana}}) | Required |
| `d` | Lowercase ASCII signing domain | Required |
| `s` | Lowercase key selector | Required |
| `p` | Raw public key of algorithm `a`, canonical padded Base64 | Required |
| `t` | Publisher-declared signing time, Unix UTC seconds | Required |
| `u` | Publisher-declared source URL, encoded as Base64url | Optional |
| `bh` | SHA-512 digest of protected bytes, padded Base64 | Required |
| `b` | Signature of algorithm `a`, padded Base64 | Required |
| `tst` | RFC 3161 TimeStampToken over the signature, the joint archival imprint, or the preceding `tst` token; not signed by the publisher | Optional; at most four, after `b` only |
| `dns` | Uncompressed wire-format DNSSEC validation chain for historical corroboration (see {{archived-dnssec}}); not signed by the publisher | Optional; at most one, after `b` only |
| `kh` | SHA-512 of the newest key-history entry at signing time (see {{kh-evidence}}); not signed by the publisher | Optional; after `b` only; SHOULD appear at most once |

`a` MUST match the `alg-name` syntax in {{abnf}}. For a registered algorithm the verifier knows, `p` MUST decode to exactly the public key length and `b` to exactly the signature length of that algorithm; otherwise the record is Invalid.

`d` MUST be a lowercase DNS hostname with at least two labels; each label follows conventional ASCII hostname syntax, and internationalized domains use valid IDNA2008 A-labels {{RFC5890}} {{RFC5891}}. IP literals, trailing dots, non-ASCII Unicode labels, and invalid A-labels are rejected; in particular, the last label MUST NOT consist only of digits, or of `0x` followed only by hexadecimal digits, because URL parsers read such names as IPv4 addresses. `s` MUST be a single lowercase DNS hostname label. The complete DNS owner name (including `s`, `_sdpp`, and `d`) MUST fit DNS wire-format limits {{RFC1035}}. A selector MUST NOT identify different key material over time.

`t` MUST be an unpadded decimal representation of an integer in the range 0 through 253402300799 (no leading zeros except `0`). It is a **publisher assertion**, not an independently trusted timestamp. Future-dated records MAY be flagged separately from cryptographic validity.

If `u` is present, its value is the canonical unpadded Base64url encoding {{RFC4648}} of an absolute ASCII HTTP or HTTPS URI {{RFC3986}} of at most 2048 octets. The decoded URI MUST have a nonempty host and no userinfo; it MAY have a path, query, or fragment. The signer SHOULD omit credentials, tracking tokens, and private query parameters. The verifier MUST NOT normalize or automatically retrieve this URI. Its host does not confer signing identity and need not equal `d`.

`p` is covered by the signature. It is not evidence that the domain authorized the key. `bh` MUST decode to exactly 64 octets. The complete normative syntax appears in {{abnf}}.

## Size limits

ML-DSA records are several kilobytes long: about 7.2 KB for `mldsa65` (7168 ASCII characters in the reference example) and 9.8 KB for `mldsa87` before timestamps. The following limits apply to every binding:

| Item | Limit |
|---|---|
| Signed part (from `v=` through the end of the `b` value) | 65536 octets |
| Record line, including all unsigned evidence fields, excluding binding framing | 131072 octets |
| Unsigned evidence fields per record (after `b`) | 8 total (`tst` at most 4, `dns` at most 1) |
| Decoded `dns` field | 16384 octets (at most 64 DNS resource records) |
| Records per file | 16 |
| SDPP data per file (all records, evidence fields, and binding framing) | 1048576 octets |
| Decoded `u` value | 2048 octets |

A record or file exceeding a limit is malformed. The signed-part limit leaves room for future algorithms with larger signatures; the line limit accommodates four post-quantum timestamp tokens alongside an archived DNSSEC chain.

## Version dispatch

A binding first identifies bounded printable ASCII lines, at most 131072 octets for **every** version. A line MUST match `versioned-record` in {{abnf}}: `v=` followed by a nonzero decimal version of one to four digits, with no leading zero, followed either by end of line or by `; ` and at least one printable octet. For example, `v=2` and `v=9999; future` are unsupported; `v=0`, `v=02`, `v=10000`, and a delimiter with no remainder are invalid. A well-framed unsupported version is **Unable to verify** without applying the version 1 grammar or doing any lookup. A `v=1` record that matches the version 1 grammar but names an algorithm the verifier does not implement is likewise **Unable to verify** without any lookup. Neither result is Invalid.

# Signing Input and Protected Content {#signing-input}

Each file-format binding specifies an exact protected byte sequence `C` and an ASCII binding identifier `F`. Binding identifiers consist of 1 to 32 lowercase ASCII letters, digits, and hyphens and MUST begin with a letter. The core binding identifier is `detached`; the experimental PDF binding {{SDPPPDF}} uses `pdf`. New bindings require a specification defining their byte extraction and signature framing; they MUST NOT change the core cryptography or key-discovery rules.

Define:

~~~
H  = SHA-512(C)
R  = canonical signed portion through the empty "b=" (no evidence)
I  = ASCII("SDPP1") || 0x00 || ASCII(F) || 0x00 || ASCII(R)
S  = ML-DSA.Sign(private_key, I, ctx = "")   // pure ML-DSA
bh = Base64(H)
b  = Base64(S)
~~~

`||` means exact octet concatenation. `I` is signed directly; there is no separate pre-hash. All fields from `v` through `bh` and the literal `; b=` are signed, including `a` and the public key `p`. Neither the Base64 signature value nor anything after it (including the delimiter before any unsigned evidence field such as `tst` or `dns`) is part of `R`. Appending or removing unsigned evidence does not require the private key and does not change `b`. The binding identifier prevents a record signed for one byte-extraction rule from being reused under another. Implementations MUST NOT perform newline normalization, Unicode normalization, perceptual processing, image re-encoding, PDF rendering, or automatic correction of protected bytes.

A verifier computes `I` from the received record and checks `ML-DSA.Verify(p, I, b, ctx = "")` for the algorithm named by `a`. ML-DSA verification rejects malformed signature encodings; no additional strictness checks are needed.

The binding MUST ensure that excluding signature storage cannot allow unsigned data to change the content that the recipient interprets. This is a safety property of each binding, not a new core feature.

## Experimental HTML Binding {#html-binding}

For `F` = `html`, `C` is the original UTF-8 document, including any initial UTF-8 byte order mark (BOM). Let `BOM` be the three octets `EF BB BF` in hexadecimal. Remove one initial BOM, if present, to obtain `body`. The flag is the ASCII digit `1` if a BOM was removed, otherwise `0`. The binding MUST NOT be used for other encodings, a second initial BOM, a NUL octet, or a body containing the literal ASCII sequence `<!--SDPP-HTML1:`. After ignoring leading and trailing HTML whitespace (09, 0A, 0C, 0D and 20 in hexadecimal) for this check only, the body MUST begin with `<!doctype html` or `<html` and end with `</html>` (ASCII case-insensitive). This is a format check, not an HTML validator.

The signed file is the following octet concatenation, with no intervening whitespace:

~~~
BOM || ASCII("<!--SDPP-HTML1:") || flag || ASCII(":") ||
ASCII(Base64(payload)) || ASCII("-->") || body
~~~

The payload consists of the record lines, each terminated by a single LF, including the last. Use canonical padded standard Base64 {{RFC4648}} without line breaks. The increase in file size, including the encoded records and framing, MUST fit the per-file SDPP data limit. Co-signers replace the one header using the combined payload.

Verifiers MUST recognize the header only at octet zero, including its mandatory BOM, and reject a misplaced or repeated marker, an unknown flag, an empty payload, or noncanonical framing or encoding as Invalid. Recover `C` by prepending `BOM` to `body` only if the flag is `1`. Reconstructing the signed file from `C` and the payload MUST reproduce every octet. A trailing comment is not a signature block.

The BOM forces UTF-8 decoding in HTML browsers. The comment occurs before the doctype or any other markup, and the Base64 alphabet contains no hyphen, so its contents cannot close the comment. A signature authenticates the source bytes, not external resources or a rendered view. Scripts can observe the comment; publishers SHOULD use a detached signature for pages that inspect or interpret their own source or require an unchanged DOM.

# Optional RFC 3161 Timestamps

The timestamp is independent evidence about the **signature** (and, when a `dns` field is present, optionally about an archived DNSSEC chain), not a second signature by the publisher. After computing `b`, a publisher or archive MAY request a timestamp from a time-stamping authority (TSA) of its choice under {{RFC3161}} as updated by {{RFC5816}}. Set `messageImprint.hashAlgorithm` to SHA-512 and `certReq` to TRUE. Two direct-token `hashedMessage` imprints are defined:

* **Bare signature imprint:** `SHA-512(Base64Decode(b))`. This establishes that the signature existed no later than `genTime`.
* **Joint archival imprint (when `dns` is present):** `SHA-512(ASCII("SDPP-DNSSEC1") || 0x00 || SHA-512(I) || SHA-512(Base64Decode(b)) || SHA-512(Base64Decode(dns)))`, where `I` is the exact signing input of {{signing-input}} and `Base64Decode(dns)` is the decoded wire-format DNSSEC chain of {{archived-dnssec}}. This jointly binds the signature and the archived DNSSEC chain to `genTime` so the chain cannot be substituted after stamping.

Do not send the file, `bh`, the Base64 text of `b`, or `t` to the TSA. A requester SHOULD use a fresh nonce and MUST check the granted response against its request, including the nonce if present. Append the canonical padded Base64 of the binary CMS `TimeStampToken`, **not** the `TimeStampResp` wrapper, as `tst`. Request the certificates needed for offline validation; the recipient independently selects the trust anchor. A token matching either direct imprint above is a **direct** token; a token matching the joint archival imprint is also an **archival** direct token.

## Renewal

A timestamp is only as durable as the TSA's signature algorithm and certificates. To extend evidence, anyone holding the file MAY append a **renewal** token: a token whose `hashedMessage` is `SHA-512` of the exact decoded octets of the **immediately preceding** `tst` field. Renewal does not need the publisher's private key and does not change `b`. A record carries at most four `tst` fields in total, so a direct token can be renewed up to three times. Long-term archives needing more can keep evidence records {{RFC4998}} outside the file.

Following the chain-validation principle of {{RFC4998}} Section 5.3, timestamp renewal is intended to preserve validity across cryptographic transitions (for example, migrating from a classical TSA to a post-quantum TSA). Accordingly, only the outermost passing token in a renewal chain is evaluated under the verifier's **current** TSA signature and key-strength policy; each covered inner token is evaluated under the policy that was acceptable at the `genTime` of the earliest passing renewal that covers it. Verifiers without a reliable historical policy MAY apply current policy throughout, rejecting any chain that does not meet it. An inner token MUST NOT self-validate using its own `genTime`. Note that inline renewal relies on SHA-512 remaining second-preimage resistant; if SHA-512 itself weakens, inline renewal cannot rescue the record and external {{RFC4998}} evidence records must recommit the original protected data under a stronger hash.

## Timestamp accuracy and multi-TSA policy {#tst-accuracy}

An RFC 3161 `TSTInfo` MAY include an `accuracy` field ({{RFC3161}} Section 2.4.2) specifying `seconds`, `millis`, and `micros`. When present, the verifier computes the exact unrounded uncertainty `A` (never rounding down) and treats the token as establishing an existence interval `[T_low, T_high] = [genTime - A, genTime + A]`.

When `accuracy` is omitted, the token's clock uncertainty is **unknown**. A token with unknown accuracy MAY still be reported as general trusted signature time (explicitly marked as having unknown accuracy), but MUST NOT be used to satisfy time-bounded security checks (specifically, a key-record `na` retirement cutoff or an archived DNSSEC `RRSIG` validity window) unless the verifier's local policy explicitly configures a maximum uncertainty bound for that TSA.

When local policy requires corroboration from two or more independent TSAs for a deadline or validity window, every required TSA MUST independently satisfy the check; the conservative upper existence bound is the **later** of the individual upper bounds (`max(T1_high, T2_high)`).

## Verification of timestamps

Verification of trusted time is OPTIONAL; recognizing the bounded evidence syntax without changing the publisher signing input is REQUIRED. Timestamp-capable verifiers MUST recognize **both** the bare signature imprint and (when `dns` is present) the joint archival imprint as valid direct **signature** time evidence, even when archival DNSSEC validation is disabled or unsupported. Only an archival direct token (or a valid renewal chain rooted at one) establishes the archive existence interval `[T_low, T_high]` for validating `dns`.

After validating the content digest and the signature, a timestamp-capable verifier parses the `tst` sequence in order and links each token to its target:

1. Decode canonical Base64 and parse the CMS SignedData {{RFC5652}} containing `TSTInfo`. Require a SHA-512 message imprint. Classify the token as:
   * a **direct** token (`bare`) if the imprint equals `SHA-512(Base64Decode(b))`;
   * an **archival direct** token (`joint`) if `dns` is present, decodes as canonical Base64 within size limits, and the imprint equals `SHA-512(ASCII("SDPP-DNSSEC1") || 0x00 || SHA-512(I) || SHA-512(Base64Decode(b)) || SHA-512(Base64Decode(dns)))`; or
   * a **renewal** token if it is not the first `tst` and the imprint equals `SHA-512` of the decoded octets of the immediately preceding `tst`.
   Otherwise the token fails.
2. Group tokens into chains rooted at each direct token (`bare` or `joint`) followed by zero or more consecutive renewals. Validate each chain from its outermost token inward:
   * Verify the CMS signature, signed content type and message digest, and the signing-certificate identifier (`SigningCertificate` or `SigningCertificateV2`) under {{RFC3161}} and {{RFC5816}}.
   * Validate a certification path {{RFC5280}} at `genTime` to a TSA anchor configured **independently** of the record. Certificates carried in the token do not confer trust. Require the TSA signer certificate's critical extended key usage to contain only `id-kp-timeStamping`; require the certificates in the path to be valid at `genTime`.
   * Enforce an acceptable signature and key-strength policy: MD5 and SHA-1 signatures and RSA keys under 2048 bits MUST NOT be accepted under current policy. Evaluate the outermost token under current policy; evaluate each covered inner token under the policy in force at the `genTime` of the earliest passing renewal that covers it, or conservatively under current policy if historical policy is unavailable. A SHA-1 ESS certificate identifier is not a SHA-1 signature. Trust-anchor self-signatures are not part of path validation. Verifiers that support TSAs signing with ML-DSA follow {{RFC9882}}; a verifier that does not support a token's signature algorithm treats that token as establishing no trusted time.
   * A renewal passes only if it validates, the immediately preceding token in the same chain validates (under the policy at this renewal's `genTime`, or at an earlier covering passing renewal's `genTime`), and its `genTime` is not earlier than the `genTime` of the token it covers. A renewal with an earlier `genTime` is ignored with a warning; it does not make the record Invalid.
3. Track renewal status strictly within each chain so that a renewal covering one direct token is never combined with the original time of a different branch.

The verifier reports, separately from the publisher's `t` and the domain outcome:

* the **original time**: the earliest `genTime` among passing direct tokens (both `bare` and `joint`), identifying the TSA and whether `accuracy` was present or unknown;
* the **renewed time**, if any: the latest `genTime` among passing renewals across all passing chains, identifying the renewing TSA. This may be a different chain from the earliest direct timestamp and MUST NOT be described as renewing that specific timestamp unless the chain links them; and
* optionally an advisory **renew-before** time: the earliest `notAfter` among the certificates in the validated path of the latest passing token in the active chain.

For display reporting, discard any fraction of the `genTime` second; any passing TSA in the same second may be named. Check certificate validity and time-bounded intervals (`na` cutoffs and archived DNSSEC windows) using full unrounded precision before reducing reporting precision. Certificate expiry after `genTime` does not by itself invalidate the token. No trust anchor or an unsupported token establishes no trusted time. Verifiers MUST NOT automatically fetch certificates, revocation data, or any URL from evidence. Local policy MAY use offline revocation information.

An evidence field must be structurally delimited and have a nonempty value without spaces or semicolons. Within that framing, noncanonical Base64, undecodable CMS, an incorrect imprint, or an untrusted TSA invalidates **only that token** (and renewals that depend on it). Continue evaluating other tokens and the core signature. Do not reject a token solely because its certificate set is not in DER sort order. Anyone can remove unsigned evidence. A trusted timestamp establishes that the signed statement existed **no later than** the attested time, not the exact signing or publication time, truth of the content, or domain ownership at that time. A token never rescues an invalid, unauthorized, or revoked signature.

# Public Key Discovery

## Key record

**DNS TXT is required on both authorization paths.** As with DKIM {{RFC6376}}, the DNS owner name {{RFC1034}} is formed from the selector (`s`) and signing domain (`d`):

~~~
<selector>._sdpp.<domain>.
~~~

The key record names the algorithm and carries the SHA-512 fingerprint of the raw public key:

~~~
ph = Base64(SHA-512(raw public key))
~~~

For example (schematic):

~~~
key1._sdpp.example.org. IN TXT (
    "v=SDPP1; a=mldsa87; ph=BASE64_SHA512_OF_KEY" )
~~~

The key record contains three required ordered tags (`v`, `a`, and `ph`) and one optional ordered tag (`na`), separated by `; ` (semicolon and ASCII SP). Without `na`, it is about 112 octets long (about 128 octets with `na`), so it fits in one DNS character-string. `ph` is the canonical padded Base64 of 64 octets; the empty value `ph=` marks the selector as revoked. The optional `na` ("not after") tag is an unpadded Unix UTC timestamp (`0` through `253402300799`) specifying the key's planned retirement cutoff; `na` MUST NOT appear on a revoked (`ph=`) record. Unknown tags or out-of-order tags MUST be rejected as malformed (fail-closed) so verifiers cannot ignore a key-record constraint they do not understand. Multiple DNS character-strings in **one** TXT resource record are concatenated in order without adding separators. Different TXT resource records MUST NOT be concatenated. A candidate is a TXT resource record whose concatenated value begins with `v=SDPP1` followed by `;` or the end of the value; exactly one candidate MUST exist for a selector, and it MUST match `key-record` in {{abnf}}. Missing, malformed, or ambiguous records MUST NOT authenticate content; unrelated TXT records MAY be ignored. CNAME aliases MAY be followed only with DNSSEC authentication of the alias chain and the final answer, subject to bounded processing, with `d` remaining the signing identity and not becoming the CNAME target.

A key record **matches** a signature record when its `a` equals the record's `a` and its decoded `ph` equals SHA-512 of the decoded `p`. When a matching key record includes `na`, the signature is accepted on either authorization path **only if** a valid trusted RFC 3161 timestamp establishes `T_high <= na` (using full unrounded `genTime + accuracy` per {{tst-accuracy}}; never using the publisher's `t`). If no qualifying timestamp exists, or if `accuracy` is omitted without a configured local policy bound, or if `T_high > na`, the verifier MUST report **Unable to verify**. A key-record `na` cutoff is for planned retirement and NEVER overrides an explicit revocation (`ph=`). Publishing a fingerprint instead of the raw key keeps the DNS answer small enough for UDP without truncation; the signature record supplies the key, and the signature covers it.

A publisher generates a dedicated signing key, publishes its key record, and signs approved content. If the TXT RRset is not DNSSEC-authenticated because the delegation is unsigned, the publisher MUST also serve the same line over HTTPS as defined below. Neither path requires signing with a TLS private key.

The SDPP key MUST be generated independently of TLS and DKIM keys. Signing implementations SHOULD protect the private SDPP key separately from credentials that permit editing public website content. In particular, the mere ability to upload or change a publicly served file MUST NOT be sufficient to authorize creation of a SDPP signature or replacement of the DNS-authorized signing key. This last separation depends on actual deployment privileges and is not guaranteed merely by selecting DNS discovery.

Selectors SHOULD identify keys instead of documents, recipients, or users. No document, unrelated website, or HTTPS endpoint can substitute for the required DNS TXT record.

## DNS trust model

The verifier MUST distinguish **signature validity** from **assurance of the domain-to-key binding**. Version 1 permits two successful results:

* **Verified (DNSSEC):** The key RRset and any relevant alias chain are authenticated through DNSSEC, locally or by a trusted validating resolver over an authenticated channel, and the key record matches the signature record. The verifier MUST NOT contact the publisher's HTTPS endpoint on this path.
* **Verified (DNS + HTTPS):** The trusted validator establishes that the TXT answer is insecure due to an unsigned delegation, the key record matches the signature record, and the HTTPS confirmation below returns a byte-identical line. Agreement of only two of the three sources is never sufficient.

Publishers need not enable DNSSEC. A verifier MUST distinguish secure, legitimately insecure, bogus, and indeterminate outcomes {{RFC4033}} {{RFC4035}} {{RFC9499}}. An AD-clear answer alone is not evidence of an unsigned delegation. A validator can supply an explicit insecurity determination; a client of a validating wire resolver can use additional, bounded delegation checks. For example, identify the enclosing zone, obtain a parent-side NOERROR/NODATA response to a DS query for an actual zone cut, and establish that the denial comes from a secure parent. NSEC3 Opt-Out can legitimately clear AD even for such a denial {{RFC5155}}. A wire client relying on that denial can verify the covering proof with an authenticated parent DNSKEY {{RFC4034}}; the presence of an RRSIG alone is insufficient. An implementation unable to classify the relevant chain MUST report **Unable to verify**. Bogus, indeterminate, missing, ambiguous, or failed DNS results MUST NOT trigger publisher HTTPS or weaker DNS retries.

Verifiers MUST preserve the authorization path in machine-readable results and distinguish it in the user interface. An application MAY require DNSSEC as local policy. Neither path proves content truth or historical authorization.

## Publisher HTTPS confirmation

Only for a confirmed unsigned delegation whose single key record either matches the signature record or is revoked, fetch `https://<d>/.well-known/sdpp/<s>.txt` ({{RFC8615}}). Use the exact validated signing domain and selector, default port 443, GET, normal HTTPS server certificate and hostname validation {{RFC9525}}, and no credentials, query, fragment, or referrer. Never use `u`, the download host, a CNAME target, or a URL supplied by a document. The signer MUST NOT reuse a TLS private key. The publisher MUST reserve this location for authorized key publication, not user uploads.

At most one redirect is followed, and only if its status is 301, 302, 307 or 308 {{RFC9110}} and its target is the same path on the alternate host: `www.<d>` when `d` does not begin with `www.`, or `d` without its leading `www.` label when it does (and the remainder still has at least two labels). The target MUST use `https`, the default port, and no query or fragment. Any other redirect is a failure. A browser-hosted verifier that cannot observe individual redirects MUST at least require the final response URL to be the original or the alternate URL. Such verifiers also need CORS headers on the redirect response.

A successful response MUST be HTTP 200, media type `text/plain` (parameters permitted), containing exactly the key record line, optionally followed by one LF or CRLF, and at most 256 octets in total. No BOM, labels, extra whitespace, HTML, or certificate is allowed. The line MUST be byte-for-byte identical to the DNS key record. A browser must be able to read a cross-origin response; `Access-Control-Allow-Origin: *` is suitable for this public, credential-free resource. On missing or invalid content, a different line, TLS, HTTP or CORS failure, return **Unable to verify**. Neither an HTTPS line without DNS nor an embedded key alone authorizes a domain.

## Public key file

A publisher SHOULD also serve the full public key at `https://<d>/.well-known/sdpp/<s>.pub`: the canonical padded Base64 of the raw public key (the same text as `p`), optionally followed by one LF. This file supports discovery and auditing, for example by tools that check a publisher's configuration. The SHA-512 digest of the public key it encodes equals the decoded `ph`. Verifiers MUST NOT require it and MUST NOT use it to authorize a key.

## DNS transport for browser verifiers

A browser-hosted SDPP verifier cannot ordinarily query arbitrary DNS TXT records through standard web JavaScript. A browser-hosted verifier performing network key discovery **MUST** use a configured trusted **DNSSEC-validating** resolver over authenticated DNS-over-HTTPS (DoH) {{RFC8484}}. The resolver location MUST be established by application or user configuration, **never** from the untrusted file, signature, `u` field, or an unverified DNS response. The verifier MUST authenticate the DoH service's HTTPS endpoint and MUST NOT silently fall back to plaintext DNS, an untrusted DoH service, or an HTTPS publisher endpoint following failure.

An RFC 8484 DoH resolver transports ordinary DNS queries and replies, separately from any publisher HTTPS request. Each key lookup begins with QNAME `s._sdpp.d.`, QTYPE `TXT` (16), QCLASS `IN` (1). Browser implementations SHOULD use `application/dns-message` and MAY use a separately documented validating-resolver interface that supplies equivalent assurance. SDPP does not endorse a particular resolver.

The client MAY rely on its configured trusted validating resolver's DNSSEC status over the authenticated DoH connection. The DNS AD bit is evidence of DNSSEC validation **only** when obtained from a resolver the client trusts to validate and to set that bit correctly, over an authenticated channel {{RFC4035}} {{RFC6840}}. A verifier MUST NOT infer DNSSEC authentication merely because the DNS query was sent over HTTPS, or because the AD bit was present in an unauthenticated response. The absence of AD does not alone establish a DNSSEC-bogus result or prove the delegation is unsigned. Authenticated DoH protects the client-to-resolver channel against local interception; **it does not authenticate unsigned DNS RRsets end-to-end** {{RFC8484}} {{RFC8932}}.

The verifier SHOULD send no credentials or document identifiers to the DoH service, SHOULD use credential-free requests where supported, SHOULD minimize query metadata and use caching, and MUST NOT upload the document, document digest, or SDPP signature. The publisher's key owner name is the sole initial DNS query name, subject to normal alias resolution. Applications MUST bound network time, DNS response size, number of aliases, and total network lookups. Failure of one configured DoH service MUST NOT trigger an implicit downgrade to untrusted DNS or publisher-hosted files. Non-browser verifiers MAY use a locally trusted system resolver or implement DNSSEC validation directly; they MUST apply the same assurance and failure semantics.

## Discovery failures and fallback

The following behavior is REQUIRED:

| DNS outcome | Verifier behavior |
|---|---|
| DNSSEC-secure key record that matches the signature record | Verified (DNSSEC) after signature verification; no publisher contact |
| Confirmed unsigned delegation and a key record that matches the signature record | Verified (DNS + HTTPS) only after signature verification and a byte-identical HTTPS line |
| DNSSEC-secure revoked key record (empty `ph=`) | Revoked; no publisher contact, regardless of timestamp |
| Confirmed unsigned delegation and a revoked key record | Revoked only if the HTTPS line is byte-identical; otherwise Unable to verify (revocation not confirmed) |
| Key record whose `a` differs from the record's `a`, or whose `ph` differs from SHA-512 of `p` | Unable to verify; no publisher contact |
| Matching key record with `na`, but no qualifying trusted timestamp with `T_high <= na` | Unable to verify |
| Explicit DNSSEC-bogus result or known validation failure | Unable to verify; no insecure fallback |
| Resolver timeout, SERVFAIL, connectivity failure, or unresolved DNS error | Unable to verify; no success inference |
| No key record, malformed key record, or multiple SDPP candidates | Unable to verify; not evidence of revocation |
| DNSSEC status not established | Unable to verify |

HTTPS confirmation is a positive requirement on the unsigned path, not recovery from a DNS failure. The `a` value of a revoked key record is not compared with the signature record.

# Optional Archived DNSSEC Evidence {#archived-dnssec}

A publisher or archive for a DNSSEC-signed domain MAY preserve historical DNSSEC authorization evidence inside a signature record's unsigned evidence tail using the optional `dns` field together with a joint RFC 3161 timestamp (`tst`). This mechanism is OPTIONAL for both signers and verifiers. It provides **historical corroboration** that the signing domain's DNSSEC-authenticated TXT key record authorized the enclosed key at an independently attested time `T`. That corroboration supports verification after a key is retired, after a domain expires or changes DNS providers, or in explicit offline archive-only workflows. Archived DNSSEC evidence NEVER replaces mandatory live verification when online and NEVER overrides a live `Revoked` result.

## Wire format of the `dns` field

The `dns` field carries the canonical padded Base64 encoding {{RFC4648}} of a flat concatenation of uncompressed wire-format DNS resource records (`NAME || TYPE(2) || CLASS(2) || TTL(4) || RDLENGTH(2) || RDATA` per {{RFC1035}} Section 3.2.1), containing the complete DNSSEC chain from the DNS Root Zone (`.`) down to `<selector>._sdpp.<domain>.` (and any CNAME targets). This self-contained wire-RR sequence is conceptually inspired by the serialized authentication-chain design of {{RFC9102}}, but is defined normatively in this document with no dependency on TLS extensions or RFC 9102 framing.

The following structural rules apply to the decoded `dns` payload:

* **Size and count limits:** The decoded payload MUST be nonempty, at most 16384 octets, and MUST contain at most 64 resource records. Trailing bytes after the last complete resource record MUST be rejected.
* **No DNS name compression:** Every domain name in an RR owner name and inside `CNAME` or `RRSIG` Signer's Name RDATA MUST be uncompressed. Any label-length octet whose top two bits are nonzero (`(octet & 0xC0) != 0`) MUST be rejected to block pointer cycles and decompression amplification.
* **Permitted classes and types:** Every RR MUST have `CLASS = IN (1)`. Only `DNSKEY (48)`, `DS (43)`, `RRSIG (46)`, `TXT (16)`, and `CNAME (5)` are permitted. Any other class or RR type (including `DNAME`) MUST cause archival DNSSEC validation to fail without affecting the core signature.

## Joint archival timestamp binding

A `dns` field has **no standalone validity**: because DNSSEC `RRSIG` validity windows are self-declared by zone signers, an attacker with a later-compromised zone key could backdate DNSSEC signatures without an external time anchor. Consequently, archived DNSSEC evidence MUST be bound by a passing **archival direct** RFC 3161 timestamp token (or a valid renewal chain rooted at one) whose SHA-512 `hashedMessage` equals:

~~~
SHA-512( ASCII("SDPP-DNSSEC1") || 0x00 ||
         SHA-512(I) ||
         SHA-512(Base64Decode(b)) ||
         SHA-512(Base64Decode(dns)) )
~~~

A bare signature timestamp (`SHA-512(Base64Decode(b))`) MUST NOT be used to validate a `dns` field. The qualifying joint timestamp establishes the unrounded uncertainty interval `[T_low, T_high] = [genTime - accuracy, genTime + accuracy]`. Per {{tst-accuracy}}, if `accuracy` is omitted and no local maximum-uncertainty policy bound is configured for that TSA, archival DNSSEC validation MUST fail closed.

Because the TSA becomes a trust anchor for historical domain-key authorization time (beyond signature age alone), verifiers MAY configure a separate set of archival TSA trust anchors or require corroboration from two or more independent TSAs (taking `max(T1_high, T2_high)` and verifying that every required TSA's interval falls within every `RRSIG` validity window).

## Root trust anchors

Verifiers validating archived DNSSEC chains MUST pin the DNS Root Zone (`.`) Key Signing Key (KSK) trust anchors by full public key or cryptographic DS digest (SHA-256 or SHA-384) together with explicit `validFrom` and optional `validUntil` validity intervals matching the IANA root trust anchor publication format {{RFC9718}}, plus an optional local distrust list. A verifier MUST NOT match a root `DNSKEY` by its 16-bit key tag alone. At least one pinned root anchor MUST be active over `[T_low, T_high]` (`validFrom <= T_low` and, if `validUntil` is present, `T_high <= validUntil`), not distrusted, and match the root `DNSKEY` that signs the root `DNSKEY` RRset.

## Historical chain validation

Given a valid core signature, a decoded `dns` RR bag, and a qualifying archival interval `[T_low, T_high]`, an archival DNSSEC verifier executes the following bounded, fail-closed checks:

1. **KeyTrap complexity budget:** Enforce a hard cumulative cap of at most **32** DNSSEC signature verifications per signature record and at most **128** per file, deduplicating identical `dns` payloads across records in the same file. Exhausting the budget terminates archival validation as unverified (never `Invalid`).
2. **Canonical RR and RRset construction:** Normalize every owner name and `RRSIG` Signer's Name to lowercase canonical wire form per {{RFC4034}} Section 6.2. Group records into RRsets by `(canonical_owner, type)`. For every `RRSIG` verification, construct the signed data per {{RFC4034}} Section 6.3: `RRSIG_RDATA` (excluding the signature field) concatenated with each RR in the covered RRset using canonical wire owner name, `type`, `class`, the RRSIG's `originalTTL`, `rdlength`, and canonical `rdata`, sorted lexicographically by `rdata` with duplicate identical RRs removed.
3. **Strict RRSIG validity window ({{RFC1982}}):** For every `RRSIG` used in the chain, evaluate `inception` and `expiration` using 32-bit serial number arithmetic {{RFC1982}} and require `inception <= floor(T_low)` and `ceil(T_high) <= expiration` (full interval containment without rounding uncertainty away). Reject any `RRSIG` where `labels` does not equal the exact label count of the RRset owner name: wildcard expansion is explicitly declined in version 1.
4. **Dated algorithm policy ({{RFC9904}}):** Validate DNSSEC signatures only with supported, non-deprecated algorithms under {{RFC9904}} and the IANA DNSSEC algorithm registries: RSASHA256 (`8`) and RSASHA512 (`10`) with RSA modulus `>= 1024` bits (permitting 1024-bit historical TLD ZSKs subject to local policy, while rejecting sub-1024-bit keys), ECDSAP256SHA256 (`13`), ECDSAP384SHA384 (`14`), and ED25519 (`15`). Accept DS digests SHA-256 (`2`) and SHA-384 (`4`); reject SHA-1 (`1`). An algorithm that is unsupported or disallowed by local policy yields unverified archive evidence, never `Invalid`.
5. **Root-to-target zone walk (max 8 zone cuts):**
   * Authenticate the root (`.`) `DNSKEY` RRset using a pinned active root anchor whose full DS digest matches a root `DNSKEY` with `protocol == 3`, zone key flag (`0x0100`) set, and `REVOKE` flag (`0x0080`) clear.
   * Walk downward through arbitrary zone cuts (at most 8 cuts from `.` to the target zone). At each parent zone, verify the `DS` RRset at the child zone name using a validated parent `DNSKEY` (evaluating a single coherent chain across key rollovers per {{RFC6840}} Section 5.11). Compute the DS digest over `canonical_wire_child_owner || child_DNSKEY_RDATA` and require that a matching child `DNSKEY` (with `protocol == 3`, zone flag set, `REVOKE` clear) signs the child `DNSKEY` RRset.
6. **Target lookup and bounded CNAME resolution (max 8 hops):** Starting at `<selector>._sdpp.<domain>.`, locate the authenticated `TXT` RRset (or authenticated `CNAME` RRset). If a `CNAME` RRset is present, verify it under its enclosing authenticated zone, require a single CNAME target, follow up to 8 CNAME hops (rejecting loops), and walk from the root (or an already-validated ancestor zone in the same `dns` bag) to authenticate the target zone. The signing identity MUST remain the original `d` from the signature record, never a CNAME target.
7. **Archived SDPP key-record matching:** Apply the standard SDPP candidate rule to the authenticated archived `TXT` RRset (exactly one `v=SDPP1` candidate matching `key-record`).
   * If the archived key record is revoked (`ph=`), report the archived DNSSEC evidence as **revoked** (never verified).
   * If the archived key record includes `na`, require `T_high <= na`; otherwise the archived evidence does not verify.
   * Require `a` to match the signature record's `a` and `ph` to equal `Base64(SHA-512(Base64Decode(p)))`.

## Dual reporting, precedence, and offline archive-only mode

Archived DNSSEC evidence is strictly additive corroboration and MUST adhere to the following precedence and reporting rules:

* **No silent fallback when online:** An online verifier MUST execute live key discovery as specified in this document. Network failure, resolver timeout, SERVFAIL, DNSSEC bogus, indeterminate status, missing key record, or key mismatch MUST keep the live outcome as **Unable to verify** and MUST NOT silently promote the verdict to `Verified (DNSSEC)` or `Verified (DNS + HTTPS)` using `dns`.
* **Live revocation always wins:** If live discovery establishes **Revoked**, the overall verdict MUST be **Revoked**, even when valid archived DNSSEC evidence predating revocation is present in the record.
* **Separate labeling:** Machine-readable results and user interfaces MUST report live verification and archived DNSSEC evidence in separate fields/panels. Verified archived evidence MUST be labeled distinctly (for example, **Archived DNSSEC evidence verified**, alongside the attested time `T`, TSA identity, and whether live revocation was checked) and MUST NEVER be displayed as `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`.
* **Explicit offline archive-only mode:** A verifier MAY offer an explicit opt-in offline archive-only mode for air-gapped or historical inspection. In that mode, the verifier performs **zero** DNS or publisher HTTPS lookups, verifies the core signature, RFC 3161 timestamps, and `dns` chain locally, and MUST display a clear warning that live revocation was not checked.

# Signing and Verification

## Publisher signing procedure

A conforming signer:

1. Selects a publisher-authorized content scope and a defined format binding.
2. Obtains the exact protected bytes `C` and binding identifier `F`.
3. Selects its SDPP signing domain and dedicated key; obtains the current publisher time and optional source URI.
4. Inserts the algorithm in `a` and the dedicated public key in `p`, computes `bh`, canonicalizes the record with empty `b`, computes the signature input, and signs it.
5. Inserts `b`, optionally obtains and appends timestamp evidence, checks the size limits, and publishes the resulting artifact using the binding's rules. If the result would exceed a limit of the binding, the signer leaves the file unchanged and reports the failure.

Signing SHOULD occur once per unchanged resource version at publication time or after the final content-changing processing stage. A signing integration MUST NOT silently sign unreviewed third-party uploads, private documents, or request-reflected data using a publisher's official signing identity. Signing scopes can be configured by normal publishing paths, content buckets, or application policy; no SDPP-specific DNS policy record is required. A signer SHOULD verify each new signature before publishing it.

## Verification procedure

A conforming verifier:

1. Identifies a supported binding, extracts its bounded records and the protected bytes `C`, and rejects malformed binding framing.
2. Dispatches on the bounded version envelope and parses each supported record before any DNS lookup. Records whose algorithm is unknown or refused by local policy are Unable to verify without any lookup.
3. Computes SHA-512(`C`) once and compares it with `bh`. A digest mismatch is **Invalid** and MUST NOT cause a key lookup for that record.
4. Verifies the signature over `I` with the enclosed key. Failure is **Invalid** and MUST NOT cause a network lookup for that record. Success alone is not domain authorization.
5. Optionally checks inline timestamps (recognizing both bare and joint imprints) and, if enabled and a `dns` field is present, validates the archived DNSSEC chain against the qualifying joint timestamp interval. Unless explicitly operating in opt-in offline archive-only mode, independently resolves the mandatory live key record, enforces any `na` retirement cutoff against trusted timestamp evidence, distinguishes revocation from a missing key, and applies the DNSSEC or DNS + HTTPS path above. No required source can be ignored to obtain a match. Lookups are deduplicated by owner name, so a file (at most 16 records) causes at most 16 key-record lookups.
6. Reports each signature independently, including the signing domain, the algorithm, the authorization path, the publisher-claimed time, the live domain result, any trusted original and renewed times (with accuracy status and TSAs), and (separately) any archived DNSSEC evidence status (never substituting archived evidence for `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`). Distinguish no token, a token not checked, and a checked token that established no trusted time.

The following outcomes are required semantically (exact display labels are not specified):

| Outcome | Meaning |
|---|---|
| Verified (DNSSEC) | Valid signature; domain-to-key association authenticated by validated DNSSEC |
| Verified (DNS + HTTPS) | Valid signature; enclosed key matches both the unsigned-delegation TXT record and the identical publisher HTTPS line |
| Invalid | Malformed supported record or binding, content digest mismatch, or failed signature |
| Revoked | Explicit revocation (empty `ph=`) through DNSSEC, or through both DNS and HTTPS for an unsigned delegation, even if a timestamp predates revocation |
| Unable to verify | Unsupported version or algorithm, algorithm refused by local policy, missing, malformed, ambiguous or mismatched key record, unconfirmed revocation, resolver or HTTPS failure, insufficient DNS assurance |
| Unsigned | No signature present in the selected binding and no malformed signature framing |

A verified result identifies the exact signing domain, not the file's delivery location. DNS + HTTPS corroboration MUST NOT be described as DNSSEC validation. A verifier MUST NOT describe a result as "post-quantum verified" as a whole: the signature algorithm is post-quantum, while the DNSSEC, Web PKI and TSA evidence used today generally rely on classical algorithms (see {{pq-security}}). Verifiers SHOULD report each of these separately.

A file with malformed signature framing MUST NOT be reported merely as unsigned. An invalid or unsupported **individual** record MUST NOT suppress a valid independent record in a correctly framed set. When records have different results, the verifier MUST present them as mixed results; it MUST NOT hide a failed signature for an expected domain behind a successful one for another domain. If the application has a user-specified expected domain, it MUST compare the exact canonical `d` value; implicit parent, sibling, or lookalike domain equivalence is prohibited.

SDPP does not prove that the signature set is complete: signatures may be removed. Multiple signatures authenticate the same `C` independently only when they use the **same binding and protected-byte definition**. A detached signature of a full signed PDF is not invariant when embedded metadata is added to that PDF.

# Detached Binding

Every core verifier MUST support the `detached` binding. The protected bytes `C` are the entire unmodified content file. A separate sidecar contains 1 to 16 SDPP record lines, each followed by one LF (`0x0A`); no blank lines, other bytes, or alternate line terminators are permitted. Each line MUST be printable ASCII and at most 131072 octets, including evidence and excluding its LF, and the sidecar MUST NOT exceed 1048576 octets in total. The naming convention is `<filename>.sdpp`, but file names are not signed identity claims.

A detached-file signer and verifier operate on content bytes and supplied sidecar bytes only. Adding or removing a record in the sidecar does not change `C` or the validity of remaining records. A missing sidecar means there is no detached signature supplied; an explicitly supplied empty or malformed sidecar is invalid framing. No content upload or signing service is needed.

An embedded binding MAY be supported by a format-specific implementation. Embedded bindings MUST respect the size limits of this document, and MAY split a record across several container structures when a single structure is too small, provided reassembly is unambiguous. No publisher needs to distribute detached sidecars for files whose binding safely embeds signatures.

# Key Lifecycle

**Rotation and planned retirement** are not emergency revocation. Provision the new key under a new selector before switching signers. Retain the key record and, for unsigned DNS, the matching HTTPS line for the old, uncompromised selector while earlier documents should verify. Retired private keys SHOULD be securely destroyed. To enforce a planned signing cutoff on a retired key without invalidating previously stamped documents, a publisher MAY append `; na=<unix>` to the non-revoked key record (in DNS and, on unsigned delegations, identically at the HTTPS location); signatures under that selector then verify only when an RFC 3161 timestamp establishes `T_high <= na`. A missing key record is **Unable to verify**, not proof of revocation. Moving to another algorithm is a rotation to a new selector. For long-lived archival documents on DNSSEC-signed domains, a publisher or archive MAY also embed archived DNSSEC evidence (`dns` + joint `tst`) per {{archived-dnssec}} before the key record is removed.

**Revocation** is an explicit, one-way withdrawal: replace the selector's key record with the same line and an empty `ph=` without `na` (for example `v=SDPP1; a=mldsa87; ph=`), in DNS and, for an unsigned delegation, at the HTTPS location. Once observed through secure DNS, or through both DNS and HTTPS for a confirmed unsigned delegation, this yields **Revoked** for every signature under that selector. A past `t`, an earlier trusted timestamp, an earlier `na` cutoff, or archived DNSSEC evidence cannot override live revocation. Emergency revocation has no timestamp exception. Never reuse or reactivate a revoked selector. Bogus or indeterminate DNS does not establish revocation. On an unsigned delegation, a revocation seen in only one channel is reported as **Unable to verify** (revocation not confirmed), because unauthenticated DNS alone must not be able to change a result to Revoked.

A publisher or someone who obtains the private key can backdate `t`. Current (or cached) domain authorization does not prove historical authorization, even when a TSA independently establishes that the signature already existed; only verified archived DNSSEC evidence ({{archived-dnssec}}) attests to historical DNSSEC authorization at the timestamped moment `T`. DNS caching and stale data can delay observation of revocation {{RFC8767}}. Cached or offline key verification MUST NOT be described as a fresh domain-key lookup.

A domain MAY also record each addition, retirement, and revocation of its keys in the optional key history ({{key-history}}), so that monitors can detect unexpected key changes. The key history never replaces the key record; DNS remains authoritative.

# Optional Key History {#key-history}

DNS shows which key a domain authorizes now. It does not show when a selector appeared, which earlier key approved it, or whether a key record was briefly replaced and then restored. A signing domain MAY publish a **key history**: an append-only sequence of entries, one per key change, each signed with ML-DSA and linked to its predecessor by SHA-512. A hash of each entry is recorded in a public transparency log, an approach adapted from Certificate Transparency {{RFC9162}}, so that monitors can detect unexpected key changes and verifiers can show when a key was added and which key endorsed it.

The key history is **informational**. It MUST NOT change any verification result defined in this document: a history entry never authorizes a key, a `revoke` entry never yields Revoked, and a missing, unavailable, or invalid history never yields Invalid or Unable to verify. DNS remains the only source of key authorization. Signers and verifiers need not implement this section. Verifiers that do MUST report history information separately from the SDPP result.

## Entry format {#kh-format}

An entry is a single line of printable ASCII. Tags appear in a fixed order and are separated by `; ` (semicolon and ASCII SP), as in signature records. The following schematic `add` entry has line breaks added for display; its placeholder fields are not valid Base64:

~~~
v=SDPPKH1; e=add; d=example.org; s=key2; a=mldsa87;
 ph=BASE64_SHA512_OF_KEY; t=1798761600; prev=BASE64_SHA512_OF_PREV;
 es=root; p=BASE64_PUBLIC_KEY; pb=BASE64_SIGNATURE;
 ob=BASE64_SIGNATURE
~~~

| Tag | Meaning | Presence |
|---|---|---|
| `v` | Entry version, exactly `SDPPKH1` | Required |
| `e` | Event: `add`, `retire`, or `revoke` | Required |
| `d` | Signing domain | Required |
| `s` | Selector to which the event applies | Required |
| `a` | Algorithm of that selector's key | Required |
| `ph` | Canonical Base64 SHA-512 of that selector's raw public key | Required; never empty |
| `t` | Publisher-declared time of the event, Unix UTC seconds | Required |
| `na` | Retirement cutoff, as in the key record | Required on `retire`; optional on `add`; absent on `revoke` |
| `r` | Exactly `root`: the added key is a root key | Optional; `add` only |
| `prev` | Canonical Base64 SHA-512 of the previous entry line, without its LF | Required, except in the first entry |
| `es` | Selector of the endorsing key | Optional; present exactly when `ob` is |
| `p` | Raw public key of the added selector, canonical Base64 | Required on `add`; absent otherwise |
| `pb` | Proof of possession: signature by the added key | Required on `add`; absent otherwise |
| `ob` | Endorsement: signature by the key named in `es` | Optional; present exactly when `es` is |

The syntax is `kh-entry` in {{abnf}}. `d`, `s`, `es`, `a`, `t`, and `na` follow the rules for the corresponding fields of signature records and key records, and `a` MUST name an algorithm the verifier implements. For an `add`, `p` MUST decode to the public key length of `a`, `ph` MUST equal SHA-512 of the decoded `p`, and `es` MUST differ from `s`. A `retire` or `revoke` entry identifies the key it affects by repeating that key's `a` and `ph`. A **root key** is a key kept offline to endorse changes; it is never published in a key record and never signs content.

## Entry signatures {#kh-signatures}

Let `U` be the entry line up to, but not including, the first `; pb=` or `; ob=`, or the whole line if neither is present. Then:

~~~
KI(role) = ASCII("SDPP1-KH") || 0x00 || ASCII(role) || 0x00 || U
pb = Base64(ML-DSA.Sign(added_key, KI("pop"), ctx = ""))
ob = Base64(ML-DSA.Sign(endorsing_key, KI("endorse"), ctx = ""))
~~~

Both use pure ML-DSA with an empty context string, as for signature records. `pb` uses the algorithm `a` of the entry and is verified with `p`; `ob` uses the algorithm and public key recorded in the `add` entry of the endorsing key. Because `KI` differs from every document signing input `I` ({{signing-input}}) at octet index 5, an entry signature can never be accepted as a document signature, or the reverse, even though the same key may produce both. A verifier checks `pb` when parsing an `add` entry.

## Chain rules {#kh-chain}

A verifier checks a history entry by entry, in order, and stops at the first violation. A history with a violation is **invalid**: the verifier reports the index of the entry (starting at 0) and the code of the violation, and MUST NOT present key information derived from that history as trustworthy. Within an entry, the rules are applied in the order listed:

| Code | Rule |
|---|---|
| `malformed` | The entry meets {{kh-format}}, and its `pb`, if any, verifies. |
| `wrong-domain` | `d` equals the domain whose history is checked. |
| `bad-genesis` | The first entry is an `add` without `prev`, `es`, or `ob`. |
| `broken-chain` | Each later entry's `prev` equals SHA-512 of the preceding line. |
| `time-reversal` | `t` is not less than the previous entry's `t`. |
| `bad-endorser` | `es` names an active key. |
| `needs-root` | While any root key is active, only a root key endorses, except that a key may endorse the `retire` or `revoke` of itself. |
| `bad-endorsement` | `ob` verifies with the endorsing key. |
| `reused-selector` | An `add` names a selector not added before. |
| `not-active` | A `retire` or `revoke` names an active key. |
| `wrong-key` | A `retire` or `revoke` repeats the `a` and `ph` of that key's `add`. |
| `already-retired` | A key's retirement cutoff, set by its `add` or by a `retire`, is set at most once. |
| `empty` | The history has at least one entry. |

A key is **active** from its `add` until a `revoke`; a retired key remains active, and can still endorse, until it is revoked. The first entry is trusted on first use: nothing earlier vouches for it. A later entry without `es` and `ob` is accepted with the warning `unendorsed`, because a publisher that has lost every key has no other way to continue. Each key also records the unendorsed entry from which its endorsements start: the first entry, or a later unendorsed `add`. Endorsement does not repair such a break; a key endorsed by a key that traces back to a later unendorsed entry is reported with that entry's index.

## Storage and retrieval {#kh-storage}

A domain that publishes a key history serves:

~~~
https://<d>/.well-known/sdpp/history/entries.txt
https://<d>/.well-known/sdpp/history/<n>.proof
https://<d>/.well-known/sdpp/history/submitter.pub
~~~

`entries.txt` contains every entry in order, each followed by one LF, with no blank lines or other content (`kh-file` in {{abnf}}). `<n>.proof` is the transparency-log proof for the entry with 0-based index `n`, written in decimal without leading zeros, and `submitter.pub` holds the public key used to submit entries to the log ({{kh-logging}}). Entries are only ever appended: a published entry MUST NOT be changed or removed, and a mistake is corrected by a later entry. Appends MUST be serialized so that two entries never extend the same predecessor.

Retrieval follows the rules for publisher HTTPS confirmation: the exact validated `d`, default port 443, GET, no credentials, query, fragment, or referrer, and at most one redirect to the same path on the alternate `www` host. A successful response is HTTP 200, with media type `text/plain` for `entries.txt` and any media type for the other files; publishers SHOULD send `Access-Control-Allow-Origin: *` for all of them. Any other outcome means that the file is unavailable, which does not affect the SDPP result.

## Transparency logging {#kh-logging}

Publishers SHOULD record every entry in at least one public, append-only transparency log. With Sigsum {{SIGSUM}}, the logged message is SHA-256 of the entry line without its LF, submitted with a key dedicated to this purpose. The submitter key MUST NOT be an SDPP signing key or root key. Its public key is published as `submitter.pub`, as one OpenSSH `ssh-ed25519` line, optionally preceded by a `sigsum-policy="<name>"` option naming the trust policy against which proofs are checked; the proof for entry `n`, in the Sigsum proof format, is published as `<n>.proof`. The log receives only the hash: entries, with their keys and signatures, stay on the domain's server. Sigsum logs 32-octet messages, so SHA-256 is used here only; every hash inside the key history is SHA-512.

A proof is checked offline, without contacting the log, as Sigsum's verifier checks it: the leaf is signed by a key in `submitter.pub` over the entry's logged message; the tree head is signed by a log that the trust policy lists, and cosigned by enough of the policy's witnesses to meet its quorum; and the leaf is included in that tree head. The policy is the one that `submitter.pub` names, or else the verifier's default policy. A verifier uses only policies that it already has and reports a name that it does not know instead of checking the proofs, so that a publisher cannot introduce its own log or witnesses. A Sigsum tree head carries no time, but each witness records when it cosigned. An entry whose proof verifies has been **on public record** since the earliest time at which the verified cosignatures meet the quorum; under a policy that requires no witnesses, a proof shows no time.

Publishers MAY also record entries in other transparency logs, including post-quantum logs as they become available, and MAY publish those receipts in the same directory under other names. Verifiers ignore receipts they do not recognize. Because entries do not depend on any log, existing entries can be recorded in a new log at any time without changing them. Some logs limit submissions per domain through a DNS record such as `_sigsum_v1.<d>`; such records are unrelated to SDPP authorization.

## The kh evidence field {#kh-evidence}

A signer that maintains a key history MAY append `; kh=<value>` to the unsigned evidence tail of a signature record, where the value is the canonical Base64 SHA-512 of the newest history entry line at signing time (`kh-evidence` in {{abnf}}). It counts toward the eight evidence fields. Like all unsigned evidence, `kh` can be added, changed, or removed by anyone; it is a pointer, not proof. A record SHOULD carry at most one `kh`. A verifier implementing this section that finds more than one ignores them all and reports the pointer as ambiguous; it MUST NOT treat the record as malformed. Verifiers that do not implement this section ignore `kh` as an unknown evidence field.

Given a valid history, a verifier reports either that the pointer matches no entry, meaning that the history was rewritten after signing or that the pointer was altered, or that it matches entry `j`, meaning that the record claims to have been signed when the history had `j + 1` entries. In the second case, the verifier warns if the signing selector was added after entry `j`, or was revoked at or before entry `j`.

## Verifier behavior {#kh-verifiers}

Retrieving a key history contacts the publisher, including on the DNSSEC path, which otherwise avoids such contact. A verifier of files MUST NOT retrieve a history without user opt-in; tools that check a domain's configuration, and monitors, MAY retrieve it. For the signing selector, a verifier with a valid history reports when the key was added; whether it was the first key, was endorsed (and by which key), or was added without endorsement; whether its endorsements trace back to a later unendorsed entry; any retirement cutoff or revocation recorded in the history; and the number of entries and of unendorsed changes. A selector absent from the history, or a key that differs from the one the history records for that selector, is reported as a warning. A verifier MAY retain the newest entry it has seen for each domain and warn when a later copy of the history does not extend it.

A verifier that checks log proofs ({{kh-logging}}) does so only for a valid history. A verifier of files checks at least the proofs of the first entry and of the entry that added the signing selector, and reports since when the history and the signing key have been on public record. Instead of a time, it reports that a proof is unavailable, that `submitter.pub` is unavailable or malformed, or that its policy is unknown; a proof that does not verify is reported as a warning. The opt-in that covers retrieving the history also covers retrieving the proofs; checking them contacts no log.

## Monitoring {#kh-monitoring}

A monitor periodically retrieves a domain's history and proofs, checks the chain rules and each proof, and compares the history with the live key records of every selector in the history or seen in signed content. It SHOULD alert on:

* an invalid history, or a copy that does not extend the one previously seen (a rewrite);
* two entries for the same domain with the same `prev`, or two different first entries (a fork);
* an `unendorsed` warning;
* a key record for a selector absent from the history; an active, non-root key with no key record; a key record whose key or retirement cutoff differs from the history; a revocation in DNS not recorded in the history; a key revoked in the history but still published; or a root key published in DNS;
* a log entry made with the submitter key that matches no history entry.

Monitors SHOULD retain the log checkpoints they verify. Inclusion and consistency proofs use only hashes, so a retained checkpoint remains usable even if the log's signature algorithm is later broken ({{kh-security}}).

## Publisher procedure {#kh-publishers}

Publishers SHOULD start a history with a root key generated and kept offline (`r=root`), followed by the first signing key endorsed by it. Root keys MUST NOT be published in key records or used to sign content. Then:

1. **Add:** append the `add` entry, publish it, and record it in the log before publishing the new key record.
2. **Retire:** append a `retire` entry whose `na` equals the `na` published in the key record.
3. **Revoke:** revoke the key record first, because revocation is urgent, then append the `revoke` entry.
4. **Recover:** if every key able to endorse is lost, or the domain changes hands, continue the existing history with an unendorsed `add`, which verifiers and monitors flag. Starting a new history instead appears as a rewrite.

## Limits {#kh-limits}

| Item | Limit |
|---|---|
| Entries per history | 2048 |
| `entries.txt` | 16777216 octets |
| Entry line, excluding its LF | 131072 octets |
| `<n>.proof` or `submitter.pub` | 65536 octets |
| Cosignature time in a proof | 253402300799 (9999-12-31T23:59:59Z) |

A history exceeding a limit is malformed, and a proof or `submitter.pub` exceeding one is not accepted. Checking one entry requires at most two ML-DSA verifications.

# Lookalike Domains {#lookalike}

A file signed by a lookalike of a well-known domain verifies for the lookalike ({{authority-separation}}). Verifiers show the exact signing domain, but a reader can miss a small difference. A lookalike is usually registered shortly before it is used, and it has no keys on public record. Verifiers MAY therefore show two signals with the signing domain: since when its key history has been on public record ({{kh-verifiers}}), and when the domain was registered. Both signals are informational: they MUST NOT change any verification result, they MUST be reported separately from it, and neither shows that a domain is legitimate ({{lookalike-security}}).

The registration date is that of the registrable domain of `d`. No date applies when `d` is itself an ICANN public suffix, or is a tenant under a suffix in the private section of the Public Suffix List {{PSL}}, such as a hosting provider's shared domain: the registration then belongs to the operator of the suffix and says nothing about the signer. An exact, non-wildcard private suffix such as `github.io` itself is different: the operator signs for its own domain, and the ICANN registration date applies. A verifier finds the RDAP service for the registrable domain in IANA's bootstrap registry for domain names, `https://data.iana.org/rdap/dns.json` {{RFC9224}}, using the first HTTPS URL of the service whose entry is the label-wise longest match. It queries `domain/<registrable domain>` relative to that URL {{RFC9082}} over HTTPS {{RFC7480}}, and takes the `eventDate` of the first event whose `eventAction` is `registration` in the domain object returned {{RFC9083}}. The response MUST be a domain object whose `ldhName` is the queried name, ignoring case and a trailing dot, and the date MUST be no earlier than 1985-01-01T00:00:00Z and no more than one day after the time of verification. Any other outcome means that the date is unavailable, which does not affect the SDPP result.

A verifier SHOULD warn when the domain was registered recently, for example less than 30 days before verification, and when the first entry of its key history was on public record before the registration date, which means that the history may belong to an earlier holder of the domain or was prepared in advance.

Looking up the date reveals the registrable domain, the client's network address, and the time to the registry, and the client's address to IANA. A verifier of files MUST NOT look up a registration date without user opt-in; tools that check a domain's configuration MAY look it up. Verifiers MUST bound the number of redirects, the size of each response, and the time spent, and connect only to public addresses.

# Deployment and Privacy

Publishers SHOULD sign each unchanged resource version once, preferably after the last content-changing processing stage instead of once per request. Different resource variants with different protected bytes require separate signatures. For HTTP distribution {{RFC9110}}, SDPP protects the complete file after undoing applicable transport content codings, excluding HTTP headers, individual range fragments, and framing. A verifier processing range responses needs the complete reconstructed artifact. Signature insertion may require updating `Content-Length` and strong ETags. The `t` value is a signing-time assertion and does not serve as a delivery or download receipt.

The signing integration SHOULD make eligible publication scopes easy to configure. It MUST NOT indiscriminately authenticate user uploads, reflected responses, or unreviewed third-party documents as official publisher content. Restricting signing authority is an **operational** requirement; the DNS record alone cannot prevent misuse when an attacker obtains signing-key access or compromises the authorized signing pipeline.

Tools that store private keys SHOULD use the PKCS#8 {{RFC5958}} seed form defined for ML-DSA in {{RFC9881}}, encrypted with a passphrase (for example PBES2 with PBKDF2 and AES-256-CBC {{RFC8018}}), so that keys can move between implementations. The seed form is 32 octets; the expanded private key can be derived from it.

The verifier MUST process content locally. Neither resolver nor publisher receives the file, digest, or signature. DNS reveals the domain and selector to the resolver. On the unsigned path, the publisher can also observe the selector, client network address, and verification time. Discovery MUST follow a user action or prior explicit opt-in that covers these contacts. Never automatically fetch `u` or allow a document to select a resolver. A TSA sees a hash of the signature (or of an earlier token) and the request time; it never sees the file. Retrieving the optional key history ({{kh-verifiers}}) contacts the publisher even on the DNSSEC path, so file verifiers do so only after opt-in. Looking up when the signing domain was registered ({{lookalike}}) reveals the domain to its registry, so file verifiers also do so only after opt-in. Checking transparency-log proofs contacts no log.

Publishers SHOULD share selectors across documents, not identify users or documents in selectors. Verifiers SHOULD deduplicate lookups and bound cache lifetimes by DNS TTL, HTTPS freshness and local policy. They MUST bound lookup count, aliases, bytes and time and avoid contacting private-network services on behalf of untrusted records. Both the DoH service and any cross-origin publisher confirmation must permit browser access.

Useful nonnormative deployment targets include one-time activation, one TXT record per signing key, zero document-by-document publisher actions, zero extra files for embedded bindings, no document-upload requirement, and one or fewer explicit verification actions after file selection. Such claims require measurement instead of presumption.

# Security Considerations

## Unsigned DNS and the trusted resolver

DoH protects the channel to a trusted resolver, not the origin of unsigned DNS data. On the unsigned path, substitution of a DNS record alone is insufficient: the signing domain must serve the same line over certificate-validated HTTPS. The two sources may share administrative control; this is not a guarantee of independent operators or protection from compromise of both channels, a trusted validator, the Web PKI, or the SDPP signing key.

The channels are also not fully independent because Web PKI domain validation itself relies on DNS. An attacker able to control the unsigned DNS answers seen by a certification authority could obtain a certificate for the signing domain and then serve a forged HTTPS line. Multi-perspective issuance corroboration {{CABFBR}} makes such attacks harder but does not remove them. DNSSEC removes this dependency.

DNSSEC authenticates DNS records under its chain of trust but does not protect against compromise of the domain's authoritative DNS administration, registrar, DNSSEC signing keys, or SDPP signing private key. DNSSEC validation failures MUST result in inability to verify, not insecure retry. For high-stakes publication, DNSSEC deployment and a verifier policy requiring DNSSEC are RECOMMENDED, but are not baseline adoption requirements.

## Post-quantum considerations {#pq-security}

ML-DSA is designed to resist attacks by quantum computers, and SHA-512 is used for every hash. An attacker who records signed files today and later obtains a cryptographically relevant quantum computer cannot use it to forge a valid SDPP signature for a key it does not hold.

The rest of the chain is weaker today. DNSSEC, the Web PKI and the TSAs commonly used for RFC 3161 tokens rely on classical algorithms such as RSA and ECDSA. An attacker with such a computer could forge DNSSEC answers, TLS certificates, or classical timestamp tokens at the time of verification, and so make a key of its choosing appear authorized or a signature appear older ("harvest now, forge later" applied to authorization and time evidence instead of the signature itself). SDPP limits this exposure in three ways: the signature algorithm is post-quantum from the start; the key record commits to the exact key with SHA-512, so post-quantum DNSSEC or Web PKI can later be adopted without changing SDPP; and timestamp renewal allows evidence to move to a post-quantum TSA. Verifiers therefore report the signature algorithm, the authorization path, and the time evidence (authority and validity) separately, and do not label a result as post-quantum as a whole. The optional key history ({{key-history}}) follows the same approach: its entries are signed with ML-DSA and chained with SHA-512, while the transparency logs that record their hashes currently use classical signatures (see {{kh-security}}).

ML-DSA signing uses fresh randomness by default (hedged signing), which reduces exposure to fault and side-channel attacks on the signer. The deterministic variant is suitable for test vectors. ML-DSA signatures are strongly unforgeable; no additional checks of key or signature encodings are needed beyond the length checks above and ML-DSA verification itself.

## Authority separation and compromised hosting {#authority-separation}

Publishing ordinary website content is different from authorizing a SDPP signing key. DNS publication can keep that authorization separate from web content hosting when the DNS administrators, private signing keys, and web-publishing infrastructure are independently secured. This separation is **not automatic**: a publisher that stores its SDPP private key on a compromised web server, or signs all user uploads, can still produce authenticated malicious content. Implementations SHOULD protect signing keys and apply restrictive publisher authorization scopes. Do not interpret SDPP as proving an editorial approval process.

A forged document signed using an unrelated, deceptive, or lookalike domain can verify successfully for that **actual** domain. Clients MUST show or make clearly accessible the exact signing domain and MUST NOT imply equivalence to a brand, parent domain, or apparent source URL without an independent policy. Verifiers MAY also show informational signals that help expose lookalike domains ({{lookalike}}).

## Revocation and historical limitations

An empty `ph=` record withdraws authorization unconditionally, though DNS caches and stale answers {{RFC8767}} can delay its observation. On an unsigned delegation, revocation requires both channels, so interference with one channel can delay a Revoked result but cannot produce a positive result. An optional `na` cutoff on a live key record limits planned retirement to signatures stamped with `T_high <= na`, but never substitutes for emergency `ph=` revocation. The publisher's `t` can be backdated. Bare TSA evidence gives only an upper bound on when a signature existed and does not prove domain ownership at that time.

## Archived DNSSEC security considerations

Archived DNSSEC evidence ({{archived-dnssec}}) introduces additional threat-model properties that verifiers and relying parties MUST understand:

* **Post-revocation replay window:** A DNSSEC `RRSIG` over a key record typically remains valid for days or weeks. If a publisher's SDPP private key is compromised and promptly revoked in live DNS (`ph=`), an attacker holding the compromised key and a previously cached pre-revocation `TXT` + `RRSIG` chain can still sign new forged documents and obtain valid joint RFC 3161 timestamps until that `RRSIG`'s expiration time. Online verifiers MUST therefore always perform live lookup (where live `Revoked` overrides archived evidence), offline archive-only verifiers MUST prominently warn that live revocation was not checked, and publishers generating archival snapshots SHOULD use shorter `RRSIG` validity periods where operational constraints allow.
* **Historical DNSSEC key compromise and domain transfer:** Archived DNSSEC proves that the DNSSEC chain authenticated `<selector>._sdpp.<domain>.` at time `T`. It does not detect whether a historical zone-signing key or registrar account was compromised during the `RRSIG` window, nor does it imply that the current owner of `d` is the same legal entity that controlled `d` at time `T` after a domain lapse or transfer.
* **Elevated TSA trust:** For bare timestamps, a compromised TSA can only backdate the existence time of an already-authorized signature. For archived DNSSEC evidence, a compromised or colluding TSA could stamp an old, expired DNSSEC chain alongside a newly forged signature (using a compromised old signing key) to fabricate historical authorization. Relying parties with high archival assurance needs SHOULD configure dedicated archival TSA trust anchors or require corroboration from two or more independent TSAs.
* **Algorithmic complexity (KeyTrap):** Malicious `dns` payloads can pack colliding key tags and bogus signatures to trigger quadratic verification work. Verifiers MUST enforce the decoded byte limit (16384 octets), RR count limit (64), uncompressed-name rule, zone-cut/CNAME caps (8 each), and hard cryptographic verification caps (32 per record, 128 per file).
* **Post-quantum archival exposure:** Classical DNSSEC signatures (RSA, ECDSA, Ed25519) and classical RFC 3161 tokens inside archived evidence are vulnerable to future cryptographically relevant quantum computers ("harvest now, forge later" applied to archived authorization chains). Archival records MUST be renewed with a post-quantum TSA before classical DNSSEC and TSA algorithms are broken; verifiers MUST NOT label archived classical DNSSEC chains as post-quantum verified as a whole.

## Key history considerations {#kh-security}

* **Continuity, not ownership:** A key history shows that each change was approved by an earlier key, back to an entry trusted on first use. It does not prove who controls the domain, or that a key was authorized in DNS at any given time. An attacker controlling the web server can append an unendorsed entry, which is flagged, or replace the history or serve different copies to different clients, which monitors that retained earlier copies and the transparency log expose. A legitimate transfer of the domain looks like a hijack, because the new holder cannot endorse its keys.
* **Root keys and stolen keys:** While a root key is active, a stolen signing key cannot endorse another key, although it can still endorse its own retirement or revocation. Without an active root key, any active key can endorse changes, including a retired key that was never revoked; publishers SHOULD record a `revoke` once a retired key is no longer needed. A stolen root key can endorse any key; it is revoked like any other key.
* **Unsigned pointer:** `kh` only indicates where a record claims to fit in a history; it proves nothing about when the record was signed.
* **Classical transparency logs:** Transparency logs available today sign with classical algorithms; Sigsum uses Ed25519 for submitters, logs, and witnesses. The key history therefore keeps everything that conveys authority post-quantum: entries are signed with ML-DSA and chained with SHA-512, and a log receives only a hash. An attacker able to forge the classical signatures could fabricate log proofs, for example to make an entry appear older or to show different observers different log contents, but could not forge an entry, an endorsement, or a link of the chain. Inclusion and consistency proofs use only hashes, so checkpoints that monitors retained before such an attack still expose a rewrite. Publishers SHOULD also record entries in a post-quantum log once one is available; the entries do not change, only the receipts. Verifiers MUST NOT describe log proofs as post-quantum unless the log's signatures are.
* **Time:** `t` is a publisher assertion. A log proof shows only that an entry existed no later than the time at which witnesses meeting the policy's quorum had cosigned a tree head that includes it ({{kh-logging}}). An entry can be much older than its proof, and a quorum of colluding witnesses could misstate the time.
* **Log availability:** A log can stop operating. Published proofs remain checkable offline, and the chain rules need no log.
* **Privacy and resources:** Retrieving a history reveals the client's address and the time to the publisher ({{kh-verifiers}}). A history can require up to 4096 ML-DSA verifications; verifiers enforce the limits in {{kh-limits}} before verifying.

## Lookalike domain signals {#lookalike-security}

* **Heuristics, not verdicts:** A recent registration, or a missing or recent public record, does not show that a domain is a lookalike, and an old registration or a long public record does not show that it is legitimate: an established domain can be compromised or change hands, and its holder can sign misleading content. Verifiers MUST NOT present either signal as a verification result.
* **Unauthenticated dates:** RDAP responses are not signed. The registry, and anyone who can impersonate the HTTPS services involved, controls the date. Some registries do not offer RDAP or omit the date, and a sale or transfer of a domain usually keeps its registration date, so an old date does not show that the current holder is the original one.
* **Prepared in advance:** An attacker can register a lookalike long before using it, and publish and log a key history for it, so that both signals look established. The warning for a public record that predates the registration exposes only histories logged before the domain was registered, such as those of an earlier holder.

## Hostile files and resource limits

Malicious files can exploit ambiguous parsers, unsigned interpretation-changing bytes, memory exhaustion, or network request amplification. Post-quantum records are larger than classical ones, so verifiers MUST enforce the size limits in this document before decoding or verifying. File bindings MUST define exactly which bytes are protected and MUST fail closed where excluded signature storage could alter rendered meaning. The core does not make files safe to render. PDF-specific parser, revision, and visual interpretation risks are addressed in a separate experimental PDF binding {{SDPPPDF}}. Verification cannot protect against a legitimate signer acting maliciously.

# Conformance and Extensibility

A **SDPP core signer** MUST implement the record format including signed `a` and `p`, at least one registered algorithm, applicable key publication rules, signing input, and at least one binding. A **SDPP core verifier** MUST implement version dispatch, both `mldsa65` and `mldsa87`, bounded parsing of the extensible unsigned evidence tail and size limits, mandatory DNS TXT (including `na` retirement cutoffs), both authorization paths, revocation, failure semantics, and the detached binding. Obtaining and validating trusted timestamps (bare and joint imprints) and validating archived DNSSEC evidence (`dns`) are optional. Publishing, logging, and checking a key history ({{key-history}}), and showing the lookalike-domain signals ({{lookalike}}), are also optional; a verifier that does not implement the key history ignores `kh` as an unknown evidence field. A **browser-hosted network verifier** MUST use authenticated DoH to a configured trusted validating resolver (except when explicitly placed in opt-in offline archive-only mode). A native verifier MAY use another adequately trusted validating interface. A **format-specific verifier** also implements the named file binding.

New signature algorithms are added through the registry in {{iana}}. An algorithm specification MUST define the `a` value, public key and signature encodings and lengths, and the signing and verification operations over the signing input `I`; it MUST NOT change the record syntax, key record, or binding rules. Future file bindings MUST define an unambiguous `F`, the precise protected bytes, record extraction/framing, maximum resources, and safeguards against unsigned interpretation-changing data. They MUST NOT add alternate identity mechanisms or DNS discovery methods as implicit dependencies. Incompatible core behavior requires a future version.

# IANA Considerations {#iana}

IANA is requested to register `_sdpp` for `TXT` in the **Underscored and Globally Scoped DNS Node Names** registry {{RFC8552}}, and `sdpp` in the **Well-Known URIs** registry {{RFC8615}} (URI suffix: `sdpp`; change controller: IETF; reference: this document; related information: selector-specific key record confirmation, public key files, and the optional key history under `history/`). No new RR type or media type is requested.

IANA is requested to create a new registry, **SDPP Signature Algorithms**, with the registration policy Specification Required {{RFC8126}}. Each entry has the fields: Name (the `a` value, matching `alg-name`), Description, Public key length, Signature length, and Reference. The designated expert checks that the specification meets the requirements in the section on conformance and extensibility. The initial contents are:

| Name | Description | Public key | Signature | Reference |
|---|---|---|---|---|
| `mldsa65` | ML-DSA-65, pure, empty context {{FIPS204}} | 1952 | 3309 | this document |
| `mldsa87` | ML-DSA-87, pure, empty context {{FIPS204}} | 2592 | 4627 | this document |

# Relationship to Other Standards

SDPP inherits domain identity, selector-based DNS key discovery, and DKIM-style fields from {{RFC6376}}. A browser uses DoH {{RFC8484}} to retrieve the TXT record. Unlike DKIM, SDPP publishes a fingerprint instead of a full key in DNS, signs the enclosed public key and binding identifier along with the exact protected-file digest, and requires publisher HTTPS confirmation for an unsigned delegation. SDPP does not sign email headers or use email canonicalization.

HTTP Message Signatures {{RFC9421}} and HTTP Digest Fields {{RFC9530}} can authenticate messages and representations. Signed HTTP Exchanges {{SignedExchanges}} can make HTTP responses portable. SDPP targets a signature carried with a standalone file without reconstructing the original HTTP exchange. Whether a profile of those standards could meet the same deployment targets with less total complexity merits review.

C2PA {{C2PA}} provides signed content credentials with broader optional provenance capabilities. SDPP deliberately limits its problem to domain authorization and exact-byte integrity. SDPP does not assert that C2PA requires a server for every use, that C2PA detects AI authorship, or that SDPP provides stronger factual assurance. ISO PDF digital signatures and their trust models must be compared in the PDF binding, not replicated in the core. DNS-based key discovery is also used elsewhere, e.g. {{RFC7929}}. New DKIM work, including post-quantum algorithms for DKIM, should be tracked for possible reuse without a dependency on unfinished proposals.

# Implementation Status

This section records the status of known implementations at the time of writing and will be removed before publication.

Open-source implementations of signing and verification exist in Go, Python, Rust, C#, Java and TypeScript (Node.js and browsers), together with a command-line tool, a desktop application, a GitHub Action and a browser verifier at https://sdpp.net. They use the ML-DSA implementations of the Go standard library, the Python `cryptography` package, the RustCrypto `ml-dsa` crate, .NET 10, the JDK 25 `ML-DSA` provider and `@noble/post-quantum`. Machine-readable positive and negative test vectors accompany this specification {{SDPPVECTORS}}; all implementations pass them and verify each other's signatures. Independent implementations, broad DNS interoperability testing, and external security review are needed before production-scale deployment. The detached binding provides a minimal interoperability baseline.

The optional key history ({{key-history}}) is implemented in the same six libraries, the command-line tool, the desktop application and the browser tools, and it has its own test vectors {{SDPPVECTORS}}. The command-line tool prepares the Sigsum log messages and leaves their submission to the Sigsum tools. The Python package, the command-line tool, the desktop application and the browser tools also check Sigsum proofs offline, with test vectors cross-checked against Sigsum's own verifier {{SDPPVECTORS}}, and look up registration dates over RDAP ({{lookalike}}). No production history has been published yet. Experience with publishing, logging and monitoring histories, and with how readers interpret the lookalike-domain signals, is still needed.

PDF embedding is addressed in a companion experimental document. It is not required for core conformance, and its compatibility and security properties require evaluation against multiple PDF parsers and an adversarial document corpus. A production deployment should measure how many ordinary PDFs can be signed automatically without changing their visible semantics.

Interoperability evaluation should include independent implementations, DNSSEC classification (including Opt-Out and indeterminate replies), publisher HTTPS, redirect and CORS behavior, setup cost, review of supported bindings, and comparison with existing standards.

--- back

# ABNF and Canonical Encodings {#abnf}

The ABNF uses {{RFC5234}} and case-sensitive literals {{RFC7405}}. Its character rules are further constrained by the semantic requirements in this document. Octet counts are enforced separately.

~~~
versioned-record = %s"v=" nonzero *3DIGIT [ %s"; " 1*( %x20-7E ) ]
record = signed-part *8( %s"; " ev-name "=" evidence-value )
signed-part = %s"v=1; a=" alg-name %s"; d=" domain
         %s"; s=" selector %s"; p=" b64text %s"; t=" timestamp
         [ %s"; u=" uri64 ] %s"; bh=" hash512
         %s"; b=" b64text
ev-name = lower *15( lower / DIGIT / %x2D )
         ; excluding v, a, d, s, p, t, u, bh, b
evidence-value = 1*( %x21-3A / %x3C-7E )

alg-name = lower *31( lower / DIGIT / %x2D )
domain = label 1*( %s"." label )
selector = label
label = alnum / ( alnum *61ldh alnum )
ldh = alnum / %x2D
alnum = lower / DIGIT
lower = %x61-7A
nonzero = %x31-39
timestamp = %x30 / ( nonzero *11DIGIT )

b64 = ALPHA / DIGIT / %x2B / %x2F
b64text = *( 4b64 ) ( 4b64 / 3b64 %x3D / 2b64 2%x3D )
hash512 = 86b64 2%x3D
uri64 = 1*( ALPHA / DIGIT / %x2D / %x5F )

key-record = %s"v=SDPP1; a=" alg-name %s"; ph="
             ( ( hash512 [ %s"; na=" timestamp ] ) / "" )
https-key-file = key-record [ [ CR ] LF ]
pub-file = b64text [ LF ]

record-line = 1*131072( %x20-7E )
detached-file = 1*16( record-line LF )

kh-entry = %s"v=SDPPKH1; e=" kh-event %s"; d=" domain
           %s"; s=" selector %s"; a=" alg-name %s"; ph=" hash512
           %s"; t=" timestamp [ %s"; na=" timestamp ]
           [ %s"; r=root" ] [ %s"; prev=" hash512 ]
           [ %s"; es=" selector ] [ %s"; p=" b64text ]
           [ %s"; pb=" b64text ] [ %s"; ob=" b64text ]
kh-event = %s"add" / %s"retire" / %s"revoke"
kh-line = 1*131072( %x20-7E )
kh-file = 1*2048( kh-line LF )
kh-evidence = %s"kh=" hash512
~~~

Every line must match `versioned-record`; only version 1 must also match `record`, with at most four `tst` fields and at most one `dns` field in the unsigned evidence tail. Unknown `ev-name` fields matching the syntax above are ignored without altering `R` or `I`. In `https-key-file`, a CR is permitted only when followed by LF. Publishers encode `tst` and `dns` values in canonical padded Base64. A delimited evidence value that fails to decode or validate contributes no trusted time or archival assurance. Canonical Base64 MUST round-trip to the same encoded octets. The `uri64` value MUST decode to a permitted ASCII URI and MUST re-encode identically. Each `kh-line` MUST match `kh-entry`, subject to the presence rules in {{kh-format}}; a `kh` evidence field matches `kh-evidence`.

# Reference Test Vector

The following is synthetic test material only. Never use the fixed seed in a real deployment. There is no live DNS authorization for `example.org`. The signature uses the deterministic ML-DSA variant so that it can be reproduced; hedged signatures from the same key differ but verify identically. Lines longer than 69 characters are wrapped using the single backslash strategy of {{RFC8792}}.

The inputs are:

~~~
Algorithm  mldsa87 (ML-DSA-87), deterministic, empty context
Seed       the 32 octets 0x00, 0x01, ..., 0x1f
Domain     example.org
Selector   key1
t          1795284000 (2026-11-21T18:00:00Z)
F          detached
C          the 13 octets "Hello, SDPP!" followed by LF
           (hex 48656c6c6f2c2053445050210a)
~~~

The private key, in the seed-only PKCS#8 form of {{RFC9881}}, is:

~~~
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
~~~

The key record, published as the TXT record at `key1._sdpp.example.org` and as the body of `https://example.org/.well-known/sdpp/key1.txt`, is:

~~~
NOTE: '\' line wrapping per RFC 8792

v=SDPP1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9\
DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
~~~

The content digest `bh`, the Base64 encoding of SHA-512(C), is:

~~~
NOTE: '\' line wrapping per RFC 8792

pfimKsOq+hx+l/ehkDR/HL7q58aqwK45VRwuHFj2ZlBdjvaxN01Qrl3wW3C2W7PAwU7x\
BWP6TFzVstQvAjmmRw==
~~~

The detached file is the following record followed by LF. The public key is 2,592 octets, the signature is 4,627 octets, and the signing input `I` is 3,623 octets: `SDPP1`, 0x00, `detached`, 0x00, and the record through `b=`.

~~~
NOTE: '\' line wrapping per RFC 8792

v=1; a=mldsa87; d=example.org; s=key1; p=l5K87C8kMGhqgvzPPC9f9mXncde\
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\
lW+BiIi+LqQqXQHMyazEhKuzgo0pg; t=1795284000; bh=pfimKsOq+hx+l/ehkDR/\
HL7q58aqwK45VRwuHFj2ZlBdjvaxN01Qrl3wW3C2W7PAwU7xBWP6TFzVstQvAjmmRw==\
; b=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
~~~

The same values, an ML-DSA-65 record with a `u=` field, encrypted and other private key forms, and the negative cases are in the accompanying machine-readable vectors {{SDPPVECTORS}}. `sdpp-timestamp-example-00.json` supplies a test-only TSA root, a direct token over this signature, a renewal token over that token, and the expected original and renewed times. With that root, the stamped and unstamped forms have the same domain result; only the stamped form establishes trusted time. Without independent trust configuration the embedded certificates alone establish no time. Required negative cases cover algorithm mismatch between the record and the key record, unknown algorithms, fingerprint mismatch, incorrect key and signature lengths, oversized records and files, too many timestamps, invalid version envelopes, changed content or signed fields, ambiguous, revoked and unconfirmed-revocation key records, and DNSSEC failures.

# Acknowledgments

The design builds on the work of the DKIM community and the existing Internet cryptography, DNS, and post-quantum standards communities.
