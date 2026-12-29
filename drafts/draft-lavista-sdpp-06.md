---
title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
abbrev: "SDPP Core"
docname: draft-lavista-sdpp-06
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
  RFC6376:
  RFC4648:
  RFC5234:
  RFC7405:
  RFC8259:
  RFC1034:
  RFC1035:
  RFC5890:
  RFC5891:
  RFC5892:
  RFC5893:
  UTS46:
    title: "Unicode IDNA Compatibility Processing"
    author:
      - org: Unicode Consortium
    date: 2025-09
    target: https://www.unicode.org/reports/tr46/tr46-35.html
  RFC3986:
  RFC4033:
  RFC4034:
  RFC4035:
  RFC5155:
  RFC6840:
  RFC7871:
  RFC8484:
  RFC9499:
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
  SDPPWITNESS:
    title: "Simple Domain Provenance Protocol (SDPP): Key Record Witnesses"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-witness-05
informative:
  RFC5958:
  RFC7480:
  RFC7929:
  RFC8018:
  RFC8767:
  RFC8792:
  RFC8932:
  RFC9082:
  RFC9083:
  RFC9224:
  RFC9421:
  RFC9530:
  RFC9881:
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
  SDPPEVIDENCE:
    title: "Simple Domain Provenance Protocol (SDPP): Optional Time and Archived DNSSEC Evidence"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-evidence-05
  DNSSURVEY:
    title: "DNS Security Census 2026: DNSSEC, CAA and Name Servers on the Top 10,000 Domains"
    author:
      - name: Arafat Afzalzada
    date: 2026-12-09
    target: https://www.stingrai.io/blog/dns-security-census-2026
  SDPPSOURCE:
    title: SDPP open-source reference implementations
    author:
      - name: Juan Lavista Ferres
    target: https://github.com/jlavista/SDPP
  SDPPEMB:
    title: "Simple Domain Provenance Protocol (SDPP): Embedded Signature Bindings"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-embedded-05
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
--- abstract

SDPP authenticates exact file bytes using a post-quantum signature and a key authorized by a signing domain. A selector-specific DNS TXT record commits to the public key. DNSSEC is the recommended way to authenticate that record. For a proven unsigned delegation, publishers also serve a labeled record over HTTPS and confirm an independent witness capture, and verifiers require agreement among three independent resolvers. This document defines records, signing input, discovery, outcomes, key lifecycle, registries and the detached binding. Companion documents specify witnesses, time and archival evidence, and embedded file formats. A signature does not establish truth, original authorship or safety.

--- middle

# Introduction

HTTPS authenticates a connection to a server, but that connection's authentication does not ordinarily travel with a downloaded PDF, image, or other file. A recipient of a copy may wish to know whether a recognizable Internet domain signed the exact content.

DKIM {{RFC6376}} already provides a practical architecture for associating a signature with a domain through a public key published in DNS. SDPP applies the same narrow idea to files, independently of how they are distributed.

The publisher publishes key information, not necessarily the signed content. A domain can sign a confidential agreement and deliver it directly to one recipient. Neither a website hosting that agreement nor a public source URI is required. The signature authenticates bytes; it does not encrypt them or control access to them.

Signed files can be kept for decades. A signature algorithm that a future quantum computer could break would allow forgeries that are indistinguishable from authentic files. SDPP therefore uses the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) {{FIPS204}} from its first version. Because ML-DSA public keys are too large for a convenient DNS TXT record, DNS carries a SHA-512 fingerprint of the key, and the full key travels in each signature record.

SDPP does not establish that a document is true or that a domain originally created it. It establishes that the protected bytes match a signature verifiable using a key authorized for the stated domain, subject to the stated DNS assurance and key-lifecycle limitations.

# Requirements Language

{::boilerplate bcp14-tagged}

# Design Principles and Non-Goals

The protocol is governed by five principles:

1. **Domain authorization:** A domain can authenticate private and public files, much as DKIM authenticates email.
2. **Adoption first:** Minimize the effort a domain owner needs to sign files and a recipient needs to check them.
3. **Reuse first:** Whenever DKIM has solved a problem SDPP needs to solve, reuse its approach unless there is a compelling reason not to.
4. **Infrastructure absorbs complexity:** Complexity belongs in infrastructure, not publisher or recipient workflows.
5. **Persistence of evidence:** A domain can withdraw authorization without erasing independently preserved evidence. Distinguish current authorization, revocation and evidence of past authorization.

Every publisher publishes one DNS TXT record per selector. The publication requirements depend on whether DNSSEC authenticates it ({{publication}}). Recipients need neither an account nor an upload service. Neither the file's own key nor control of a website alone authorizes a key. The SDPP signing key is not the TLS certificate key.

SDPP intentionally excludes proof of original authorship, content truthfulness, identity of an individual author, AI-generated content labels, transformation histories, perceptual matching, watermarking, mandatory trusted timestamps, centralized trust lists, and a domain signing policy. A missing signature is not proof of falsity. The initial protocol does not define authentication of dynamic browser-rendered pages or their external dependencies.

# Model and Terminology

**Signing domain** (`d`): the Internet DNS domain whose signing key is named in the signature, not necessarily the hostname serving the file.

**Selector** (`s`): a name identifying a particular public key for that signing domain.

**Protected bytes** (`C`): the exact sequence of octets defined by a file-format binding as the content to authenticate.

**Binding identifier** (`F`): an ASCII label identifying the rules used to obtain `C` and extract the SDPP records.

**Signature record**: a canonical signed statement containing the algorithm, domain, selector, public key, claimed time and content hash, followed by its signature and optional bounded unsigned evidence fields (such as RFC 3161 timestamps and an archived DNSSEC chain).

**Key record**: the DNS TXT line `v=SDPP1; a=...; ph=...` (with an optional `; na=...` retirement cutoff on non-revoked keys). It names the algorithm and commits to the authorized public key. The DNS owner supplies the domain and selector.

**Labeled record**: a public JSON file identifying the domain, selector, algorithm and fingerprint. It includes the raw public key for an active or retired key. Its filename derives from the original fingerprint, not the selector ({{publisher-files}}).

**Archived DNSSEC evidence**: an optional self-contained uncompressed DNSSEC validation chain (`dns`) carried in the unsigned evidence tail and bound to the signature record by a joint RFC 3161 timestamp. It offers historical corroboration and is reported separately from live verification.

**Key record witness**: an independent service that makes a dated copy of an individual selector's HTTPS key record available to readers ({{SDPPWITNESS}}).

**Registrable domain**: the public suffix of a domain name in the ICANN section of the Public Suffix List {{PSL}}, plus the label to its left; for `www.example.co.uk`, it is `example.co.uk` (see {{lookalike}}).

**Publisher**: an entity authorized by the signing domain to sign content, including content that is never publicly available. A CDN or publishing pipeline can be its signing agent.

**Verifier**: an implementation that checks the content hash and signature locally using the enclosed public key, then checks whether the signing domain authorizes that key.

**Key-authorization path**: either an authenticated DNSSEC answer, or agreement by three independent resolvers for a proven unsigned delegation. A public record or a consented HTTPS fetch can corroborate, but never replace, this latter path.

**Trusted resolver**: a DNSSEC-validating recursive resolver selected by the verifier's application or local configuration, not by document contents. For a browser-hosted verifier, its identity and the client-to-resolver connection are authenticated using DoH over HTTPS.

A successful SDPP result is associated with the specific value of `d`. A verifier MUST NOT infer a different publisher from the delivery URL, filename, document appearance, or a parent/sibling domain.

# Signature Algorithms

Each signature record and each key record names its signature algorithm in the `a` tag. This document defines two algorithms, both pure ML-DSA as specified in {{FIPS204}}, and creates a registry for future ones (see {{iana}}):

| Name | Algorithm | Public key | Signature |
|---|---|---|---|
| `mldsa65` | ML-DSA-65 (pure) | 1952 octets | 3309 octets |
| `mldsa87` | ML-DSA-87 (pure) | 2592 octets | 4627 octets |

Verifiers MUST support both `mldsa65` and `mldsa87`. Signing tools SHOULD default to `mldsa87`. A publisher chooses the algorithm per key; one selector names exactly one key and therefore exactly one algorithm. There is no negotiation: for an active key, the algorithm in the key record MUST equal the algorithm in the signature record, and the key record commits to the exact public key.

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

The order, spelling, punctuation and encodings are fixed. Separate fields with `; ` (semicolon and one ASCII SP); no folding, extra whitespace or trailing semicolon is permitted. Only `u` is optional before `b`. An unknown, repeated or misplaced signed field is Invalid.

After the complete `b` value, a record MAY carry unsigned evidence on the same line. Every verifier MUST enforce the `ev-name` and `evidence-value` grammar in {{abnf}}, the field and line limits below, and exclusion of the signed names `v`, `a`, `d`, `s`, `p`, `t`, `u`, `bh`, `b`. Bad framing is Invalid. The names `tst` and `dns` are reserved for {{SDPPEVIDENCE}} and `wit` for {{SDPPWITNESS}}. Each `wit` field MUST satisfy `wit-value` and any locator restrictions for a recognized identifier. After these checks ignore unsupported evidence, including unrecognized witness identifiers. Evidence is never part of `R` or `I`; an unusable but correctly framed value supplies no evidence and does not by itself invalidate the signature.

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
| `wit` | Unsigned key record witness identifier and locator after `b` ({{SDPPWITNESS}}) | Optional, repeatable |

`a` MUST match the `alg-name` syntax in {{abnf}}. For a registered algorithm the verifier knows, `p` MUST decode to exactly the public key length and `b` to exactly the signature length of that algorithm; otherwise the record is Invalid.

`d` and `s` MUST meet the name rules below. A selector MUST NOT identify different key material over time.

`t` MUST be an unpadded decimal representation of an integer in the range 0 through 253402300799 (no leading zeros except `0`). It is a **publisher assertion**, not an independently trusted timestamp. Future-dated records MAY be flagged separately from cryptographic validity.

If `u` is present, its value is the canonical unpadded Base64url encoding {{RFC4648}} of an absolute ASCII HTTP or HTTPS URI {{RFC3986}} of at most 2048 octets. The decoded URI MUST have a nonempty host and no userinfo; it MAY have a path, query, or fragment. The signer SHOULD omit credentials, tracking tokens, and private query parameters. The verifier MUST NOT normalize or automatically retrieve this URI. Its host does not confer signing identity and need not equal `d`.

`p` is covered by the signature. It is not evidence that the domain authorized the key. `bh` MUST decode to exactly 64 octets. The complete normative syntax appears in {{abnf}}.

## Domain names and input conversion {#domain-names}

The wire value of `d` MUST already be canonical lowercase ASCII. Use two or more dot-separated hostname labels, each 1 to 63 octets, at most 253 octets total without a trailing dot. Reject non-ASCII octets, uppercase, IP literals, empty labels and a final label that is all digits or `0x` followed by hexadecimal digits only. `s` is a single lowercase ASCII hostname label. The full owner including `s`, `_sdpp`, `d` and root MUST fit the 255-octet DNS wire limit {{RFC1035}}.

Apply strict IDNA2008 {{RFC5890}} {{RFC5891}} {{RFC5892}} {{RFC5893}} with the Unicode 15.0.0 repertoire. Require non-reserved LDH labels or valid A-labels: reject reserved hyphens in positions three and four except in a valid `xn--` label. Decode each A-label to its NFC U-label, enforce code-point validity, leading combining mark, contextual (including joiners) and bidirectional rules for the domain, and require exact re-encoding. Never map, case-fold or repair a received name. An invalid wire name in a signature record is **Invalid** before network access. An invalid name in a retrieved file makes that file malformed, not the signature. A verifier without the required tables that cannot classify a character MUST return **Unable to verify**, not accept or guess. A code point unassigned in Unicode 15.0.0 is invalid even on a newer runtime. Updating this repertoire requires a protocol revision.

For human-entered domain names only (including an expected domain), apply {{UTS46}} ToASCII once with nontransitional processing, STD3 ASCII rules, hyphen, bidi, joiner and DNS length checks enabled. Reject errors and apply the strict wire checks to the result. Show the resulting name before signing and sign only the ASCII form. Display a validated internationalized name in Unicode and ASCII together, marking mixed-script labels. Identical forms need not be repeated. The ASCII name is authoritative, including for exact comparison and discovery.

## Size limits

ML-DSA records are several kilobytes long: about 7.2 KB for `mldsa65` (7168 ASCII characters in the reference example) and 9.8 KB for `mldsa87` before timestamps. The following limits apply to every binding:

| Item | Limit |
|---|---|
| Signed part (from `v=` through the end of the `b` value) | 65536 octets |
| Record line, including all unsigned evidence fields, excluding binding framing | 131072 octets |
| Unsigned evidence fields per record (after `b`) | 8 total (`tst` at most 4, `dns` at most 1, `wit` at most 4) |
| Records per file | 16 |
| SDPP data per file (all records, evidence fields, and binding framing) | 1048576 octets |
| Decoded `u` value | 2048 octets |
| Publisher JSON file, including the final LF | 4096 octets |

A record or file exceeding a limit is malformed. The signed-part limit leaves room for future algorithms with larger signatures; the line limit accommodates four post-quantum timestamp tokens alongside an archived DNSSEC chain.

## Version dispatch

A binding first identifies bounded printable ASCII lines, at most 131072 octets for **every** version. A line MUST match `versioned-record` in {{abnf}}: `v=` followed by a nonzero decimal version of one to four digits, with no leading zero, followed either by end of line or by `; ` and at least one printable octet. For example, `v=2` and `v=9999; future` are unsupported; `v=0`, `v=02`, `v=10000`, and a delimiter with no remainder are invalid. A well-framed unsupported version is **Unable to verify** without applying the version 1 grammar or doing any lookup. A `v=1` record that matches the version 1 grammar but names an algorithm the verifier does not implement is likewise **Unable to verify** without any lookup. Neither result is Invalid.

# Signing Input and Protected Content {#signing-input}

Each file-format binding specifies an exact protected byte sequence `C` and an ASCII binding identifier `F`. Binding identifiers consist of 1 to 32 lowercase ASCII letters, digits, and hyphens and MUST begin with a letter. The core binding identifier is `detached`; {{SDPPEMB}} defines common rules and sixteen embedded bindings for images, media, documents and text. New bindings require a specification defining their byte extraction and signature framing; they MUST NOT change the core cryptography or key-discovery rules.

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

A key record **matches** a signature record when its `a` equals the record's `a` and its decoded `ph` equals SHA-512 of the decoded `p`. When a matching key record includes `na`, the signature is accepted on either authorization path **only if** a valid trusted RFC 3161 timestamp establishes `T_high <= na` (using full unrounded `genTime + accuracy` per {{SDPPEVIDENCE}}; never using the publisher's `t`). If no qualifying timestamp exists, or if `accuracy` is omitted without a configured local policy bound, or if `T_high > na`, the verifier MUST report **Unable to verify**. A key-record `na` cutoff is for planned retirement and NEVER overrides an explicit revocation (`ph=`). Publishing a fingerprint instead of the raw key keeps the DNS answer small enough for UDP without truncation; the signature record supplies the key, and the signature covers it.

A publisher generates a dedicated signing key, publishes its DNS key record under the applicable profile below, and signs approved content. Neither profile uses a TLS private key to sign content.

The SDPP key MUST be generated independently of TLS and DKIM keys. Signing implementations SHOULD protect the private SDPP key separately from credentials that permit editing public website content. In particular, the mere ability to upload or change a publicly served file MUST NOT be sufficient to authorize creation of a SDPP signature or replacement of the DNS-authorized signing key. This last separation depends on actual deployment privileges and is not guaranteed merely by selecting DNS discovery.

Selectors SHOULD identify keys instead of documents, recipients, or users. No document, unrelated website, or HTTPS endpoint can substitute for the required DNS TXT record.

## Publisher files and filenames {#publisher-files}

Use the signing domain and configured DNS selector from {{domain-names}}. Preserve every subdomain label. Reject URLs, ports, paths, wildcards and invalid names. A key fingerprint determines a filename, **not** a selector. For example, `key1` remains `key1` in the signature, the DNS owner and the public file.

Compute a single SHA-512 digest of the canonical binary public key: exactly the 1952 octets for `mldsa65` or 2592 octets for `mldsa87` output by `pkEncode` in {{FIPS204}}, equivalently the decoded `p`. Do not include a wrapper, textual encoding, metadata, filename or line ending. Use this one digest for DNS, the labeled record and the filename:

1. Encode all 64 digest octets as standard padded Base64 ({{RFC4648}}, Section 4) for `ph`. When starting with `ph`, strictly decode it, require 64 octets and require identical re-encoding.
2. Encode those same raw octets in Base32 ({{RFC4648}}, Section 6). Take the first 20 symbols in order and lowercase them. These encode exactly the first 100 bits, through the high four bits of octet 13. Do not hash again or truncate the Base64 text.
3. Join five groups of four symbols with ASCII hyphens. The entire 24-character stem MUST match `[a-z2-7]{4}(-[a-z2-7]{4}){4}`. Append `.json`.

The location is exactly:

~~~
https://<d>/.well-known/sdpp/<stem>.json
~~~

The publisher file MUST be a single JSON object ({{RFC8259}}) encoded as the ASCII subset of UTF-8. Use the fixed order, case, types and punctuation of `record-file` ({{abnf}}). The last octet MUST be a single LF. Check the 4096-octet limit before decoding. Reject a BOM, CR, other whitespace, escape sequences, duplicate or unknown members, alternate ordering and trailing data. Do not accept a signed copy in place of the publisher file. Comparing the input with a strict re-encoding checks the representation; never repair received bytes. Schematic active and revoked files, with placeholders for the Base64 values:

~~~
{"v":"SDPP1","d":"x.test","s":"k","a":"mldsa87","p":"P","ph":"H"}
{"v":"SDPP1","d":"x.test","s":"k","a":"mldsa87","ph":""}
~~~

In an active or retired record, `p` is the canonical padded Base64 of the raw public key. Require a nonempty value and the exact key size for a known algorithm. Decode it, compute SHA-512, and require the canonical padded Base64 of all 64 digest octets to equal `ph`. If DNS has a cutoff, append the final member `na` as an unquoted decimal integer, with the same limits as the DNS timestamp. For revocation, `ph` is the empty string; omit both `p` and `na`. The record is not the text of the DNS TXT resource record.

The stem is only a lookup identifier. Publishers MUST check for conflicts before writing a file, including in a batch and against previously allocated locations. Keep allocations by canonical domain, selector and **full** digest. The same key on different domains has the same filename but requires different labels. Two selectors for one key on one domain cannot share a location. If another selector, algorithm or full digest claims that location, report the conflict and refuse publication; never overwrite it or invent a suffix. Only the lifecycle changes below may alter an existing binding.

### Checking a public file {#file-checks}

Take the expected domain and selector from the signature under review or the caller's original lookup context, never from a response. Derive the expected path from the supplied public key or expected full fingerprint when available. With only `d` and `s`, obtain the current nonempty `ph` from DNS first. An empty `ph=` supplies no location. Never guess a URL or let a file change the expected identity or trigger further discovery.

Apply the same checks to live, cached, archived and witnessed copies. First check syntax, field values and internal key consistency without assuming a match. Then check the original publisher URL, `d`, `s`, `a`, full `ph` and any `na` against the independent lookup context, including the agreed DNS record when applicable. Compare `p` with the enclosed key when available. A verifier with only DNS can check the digest of a received key; it cannot reconstruct the key from a fingerprint. For a revocation use the saved prior digest for the path. Do not use an archive host or a local download name as the original location.

A valid but different record at the exact expected URL is a conflict under {{SDPPWITNESS}}, even if its own `ph` would imply another filename. For this comparison only, an unrecognized algorithm with a bounded nonempty key and matching digest, or a correctly formed revocation, can supply conflicting evidence. An unsupported algorithm MUST NOT authorize a key.

Distinguish malformed input, domain mismatch, selector mismatch, algorithm mismatch, key hash mismatch and wrong publication filename in diagnostics. Never repair a record or cache a mismatch as a valid file. Scope cached files by domain, selector, full digest and file type, not by stem; recheck against the original context and current constraints before reuse.

Offline inspection of a renamed file needs no DNS, URL or filename. Check its syntax and internal consistency, report the declared identity, and reconstruct the expected path from the validated fingerprint without fetching it. For a revocation report that the location is unknown without the prior fingerprint. A file alone proves neither domain authorization nor key ownership.

## Publication profiles {#publication}

DNSSEC authenticates DNS data, not just the connection to a resolver. Deployment is uneven. In a December 2026 census {{DNSSURVEY}}, DNSSEC validated for 10.8% of the 9,937 domains in the Tranco top 10,000 that returned a delegation. This measures that sample, not Internet-wide deployment or the fraction of users behind validating resolvers.

* **DNSSEC (RECOMMENDED):** Publish the TXT record under a validated chain of trust. No labeled record or key record witness is required. A publisher MAY provide both for monitoring.
* **Unsigned DNS:** Only a proven unsigned delegation is eligible. The publisher MUST serve each selector's labeled `.json` file ({{publisher-files}}) as `application/json` with HTTP 200 and no redirect. Before using a new signing key, the publisher MUST confirm a matching dated capture by at least one independent key record witness under {{SDPPWITNESS}}. A save request or index listing is not a capture. Readers require the three-operator check below because unsigned answers can be spoofed.

These are requirements on publication, not permission to contact the publisher when verifying a file. A publisher can satisfy the capture requirement before a copy is old enough for a reader's public-record policy. A resolver-only result reports less evidence; it does not establish that the publisher met the unsigned profile. No witness or HTTPS response can repair a DNSSEC failure.

## DNS trust model

The verifier MUST distinguish **signature validity** from **assurance of the domain-to-key binding**. Version 1 permits four successful results:

* **Verified (DNSSEC):** The key RRset and any relevant alias chain are authenticated through DNSSEC, locally or by a trusted validating resolver over an authenticated channel, and the key record matches the signature record. The verifier MUST NOT contact the publisher's HTTPS endpoint on this path.
* **Verified (DNS, 3 resolvers):** Three distinct, independently operated resolvers agree on the matching key under a proven unsigned delegation.
* **Verified (DNS + public record):** The preceding check succeeds and dated observations satisfy the local key record witness policy {{SDPPWITNESS}}. This indicates more evidence than resolver agreement alone and less assurance than DNSSEC.
* **Verified (DNS + HTTPS):** The three-resolver check succeeds and the consented confirmation below returns the exact expected JSON record.

Distinguish secure, insecure because of authenticated unsigned delegation, bogus, and indeterminate results {{RFC4033}} {{RFC4035}} {{RFC9499}}. Choose the validation mode from trusted configuration before lookup:

* **Local validation** (RECOMMENDED): the resolver transports records. Validate the chain to an independently configured root trust anchor, checking DS and DNSKEY links, RRset signatures, validity periods, relevant aliases and negative proofs. Neither the resolver's AD bit nor transport security substitutes for validation. Bound attempts, work and response sizes. Missing proofs, unsupported algorithms and failed validation MUST NOT trigger delegation of validation to a resolver.
* **Trusted-resolver validation**: rely only on an explicitly trusted validating resolver over an authenticated channel. Its secure assertion (for example, AD with the semantics of {{RFC4035}} and {{RFC6840}}) must cover the entire relevant answer. A verifier checking a single signature on a proof using keys vouched for by the resolver is still relying on that resolver, not validating locally from the root.

For either mode an unsigned delegation requires authenticated denial of DS at an actual zone cut by a secure parent. Use an explicit, authenticated validator determination with these semantics or verify the parent-side NSEC or NSEC3 denial, including the relevant delegation and coverage checks {{RFC4034}} {{RFC5155}}. NSEC3 Opt-Out may clear AD; a covering RRSIG must itself validate under an authenticated parent key. NOERROR/NODATA without proof of the cut, AD clear, missing signatures, a timeout or agreement among resolvers proves nothing. Resolver agreement MUST NOT be used to infer an unsigned delegation.

Verifiers MUST report the actual mode (local or trusted resolver), resolver or trust policy used, DNSSEC status and authorization path in details and machine-readable results. An application MAY require DNSSEC. Except for the revocation precedence below, bogus, indeterminate, missing or ambiguous DNS answers yield **Unable to verify**; never downgrade, retry with weaker checks or invoke publisher HTTPS for these results.

## Three-resolver agreement and key record witnesses

For a proven unsigned delegation, obtain one well-formed candidate from each of three independent operators over authenticated channels. Compare the exact candidate lines including retirement. Use an independently configured bounded pool, never names supplied by the document. A reserve operator MAY replace only an unavailable transport, not a negative, malformed, bogus, indeterminate or conflicting answer. A classified empty `ph=` from any consulted operator yields Revoked. Otherwise fewer than three usable responses or any disagreement MUST yield Unable to verify. Name the operators used. Do not count retries or multiple addresses of one operator separately.

After agreement, matching the enclosed key and checking retirement, verifiers implementing {{SDPPWITNESS}} SHOULD consult configured key record witnesses by default unless disabled. Check the captured JSON against the enclosed key, original `d` and `s` and agreed DNS fields. A newest conflicting observation gives Unable to verify, not Revoked. An unavailable observation does not undo agreement; a recent qualifying match carries a warning. A core-only verifier may omit these lookups. A DNSSEC result does not require them. Do not silently promote resolver agreement to HTTPS, public record or DNSSEC, or use a historical result to repair a live failure.

## Publisher HTTPS confirmation

Verifiers MUST NOT contact the publisher for confirmation without separate, explicit user consent or prior explicit caller configuration for this purpose. Permission to query DNS is not consent to contact the publisher. Disclose that the publisher can learn the client's network address, time and requested key fingerprint prefix. Without consent, make no request. Offer this check only after agreement if witnesses have not corroborated the record and no conflict was found.

Only with that permission and after three resolvers agree on a matching non-revoked key for a confirmed unsigned delegation, fetch the `.json` URL in {{publisher-files}} ({{RFC8615}}). Use the exact validated signing domain and the stem derived from the enclosed key, default port 443, GET, normal HTTPS server certificate and hostname validation {{RFC9525}}, and no credentials, query, fragment, or referrer. Never use `u`, the download host, a CNAME target, or a URL supplied by a document. The signer MUST NOT reuse a TLS private key. The publisher MUST reserve this location for authorized key publication, not user uploads.

At most one redirect is followed, and only if its status is 301, 302, 307 or 308 {{RFC9110}} and its target is the same path on the alternate host: `www.<d>` when `d` does not begin with `www.`, or `d` without its leading `www.` label when it does (and the remainder still has at least two labels). The target MUST use `https`, the default port, and no userinfo, query or fragment. Any other redirect is a failure. A browser-hosted verifier that cannot observe individual redirects MUST at least require the final response URL to be the original or the alternate URL. Such verifiers also need CORS headers on the redirect response. The expected `d` does not change. This allowance does not apply to archive captures.

A successful response MUST be HTTP 200, media type `application/json` (parameters permitted), carrying exactly one `record-file` as in {{publisher-files}}. Require {{file-checks}}. A browser must be able to read a cross-origin response; `Access-Control-Allow-Origin: *` is suitable for this public, credential-free resource. Missing or invalid content, a different record, TLS, HTTP or CORS failure gives **Unable to verify** for requested confirmation. Neither an HTTPS record without DNS nor an embedded key alone authorizes a domain.

## Public key file

The same JSON object supplies the key for configuration checks and auditing. A verifier MUST NOT use the key in the publisher file as its own authorization or require an HTTPS request for a DNSSEC result. An archived or signed copy is not a replacement for live DNS.

## DNS transport for browser verifiers

Browser-hosted network verifiers MUST use authenticated DNS-over-HTTPS (DoH) {{RFC8484}} to a configured endpoint, never one selected by a file, signature, `u` or unverified response. Use DNS wire messages (`application/dns-message`) or an interface providing equivalent assurance. Authenticate the endpoint, omit credentials and referrers and minimize metadata. DoH protects transport, not the origin of unsigned data {{RFC8932}}. Native applications MAY use another authenticated or locally trusted validating interface subject to the same mode and failure rules.

Begin with `s._sdpp.d.`, TXT (16), IN (1). Request DNSSEC data (DO) for local validation; signal DO or AD when relying on authenticated resolver status. For each wire query, including delegation checks, the client MUST request zero-prefix EDNS Client Subnet (ECS) {{RFC7871}}: option 8, family 1, source and scope prefix lengths zero, no address octets. Never supply a client subnet or retry with a nonzero prefix. Where a validating interface constructs queries, require equivalent suppression of client subnet disclosure. The resolver still sees the client's address; this request cannot guarantee its behavior.

Bound time, aliases, answer sizes, delegation checks and total queries. Do not switch to plaintext DNS or publisher files on transport failure.

Retry only a transport failure, within the original deadline and trust policy. Never retry to replace a contradictory answer, denial, expiration or failed validation. A configured privacy relay or proxy MUST NOT be bypassed by a direct request if it fails. Separate relay and resolver operators can reduce correlation of network addresses and queries; they cannot guarantee anonymity.

Reuse within a verification operation does not require a persistent cache. If caching across operations, label cached evidence and limit reuse to the shortest remaining lifetime across the relevant DNS TTLs, signature expirations, HTTP freshness and local policy. An expired or stale answer is not proof of current authorization. Even inside those limits an older validly signed answer can be replayed until it expires. Distribute root trust anchor changes through an authenticated update process independent of the resolver.

## Discovery failures and fallback

The following behavior is REQUIRED:

| DNS outcome | Verifier behavior |
|---|---|
| DNSSEC-secure key record that matches the signature record | Verified (DNSSEC) after signature verification; no publisher contact |
| Proven unsigned delegation, identical matching non-revoked key from three operators | Verified (DNS, 3 resolvers), subject to the witness and optional confirmation rules above |
| DNSSEC-secure revoked key record (empty `ph=`) | Revoked; no publisher contact, regardless of timestamp |
| Proven unsigned delegation and a classified revocation | Revoked; no witness or publisher contact |
| Key record whose `a` differs from the record's `a`, or whose `ph` differs from SHA-512 of `p` | Unable to verify; no publisher contact |
| Matching key record with `na`, but no qualifying trusted timestamp with `T_high <= na` | Unable to verify |
| Explicit DNSSEC-bogus result or known validation failure | Unable to verify; no insecure fallback |
| Transport failure without sufficient independent answers, SERVFAIL or unresolved DNS error | Unable to verify; no success inference |
| No key record, malformed key record, or multiple SDPP candidates | Unable to verify; not evidence of revocation |
| DNSSEC status not established | Unable to verify |

HTTPS confirmation is an optional last resort for an uncorroborated agreement, not recovery from a DNS failure. The `a` value of a revoked key record is not compared with the signature record.

# Signing and Verification

## Publisher signing procedure

A conforming signer:

1. Selects a publisher-authorized content scope and a defined format binding.
2. Obtains the exact protected bytes `C` and binding identifier `F`.
3. Selects its SDPP signing domain and dedicated key; obtains the current publisher time and optional source URI.
4. Inserts the algorithm in `a` and the dedicated public key in `p`, computes `bh`, canonicalizes the record with empty `b`, computes the signature input, and signs it.
5. Inserts `b`, optionally obtains and appends timestamp evidence, checks the size limits, and returns the resulting artifact using the binding's rules. If the result would exceed a limit of the binding, the signer leaves the file unchanged and reports the failure.

Signing SHOULD occur once per unchanged resource version after the final content-changing processing stage. A signing integration MUST NOT silently sign unreviewed third-party uploads, private documents, or request-reflected data using a publisher's official signing identity. Explicitly authorized private signing is permitted. A signer SHOULD verify each new signature before distribution and omit `u` for confidential locations.

Signers implementing the archived evidence profile SHOULD preserve a locally validated DNSSEC chain and a timestamp binding the chain and signature together as specified in {{SDPPEVIDENCE}}. This is not a condition of core signature validity. A recipient MAY add the evidence without the signing key.

## Verification procedure

A conforming verifier:

1. Identifies a supported binding, extracts its bounded records and the protected bytes `C`, and rejects malformed binding framing.
2. Dispatches on the bounded version envelope and parses each supported record before any DNS lookup. Records whose algorithm is unknown or refused by local policy are Unable to verify without any lookup.
3. Computes SHA-512(`C`) once and compares it with `bh`. A digest mismatch is **Invalid** and MUST NOT cause a key lookup for that record.
4. Verifies the signature over `I` with the enclosed key. Failure is **Invalid** and MUST NOT cause a network lookup for that record. Success alone is not domain authorization.
5. Processes supported optional evidence separately ({{SDPPEVIDENCE}}). Computes the public key fingerprint from `p` as in {{publisher-files}}. For live verification, resolves the mandatory key record and applies the discovery, retirement and revocation rules before any key record witness lookup ({{SDPPWITNESS}}). Deduplicate DNS lookups by owner (at most 16 per file); compare each signature's key independently and bound auxiliary queries separately. Historical or offline checks never supply live authorization.
6. Reports each record independently with its domain when known, algorithm, claimed time, live result, assurance details and any separate evidence status.

The following detailed outcomes are required:

| Outcome | Meaning |
|---|---|
| Verified (DNSSEC) | Valid signature; domain-to-key association authenticated by validated DNSSEC |
| Verified (DNS, 3 resolvers) | Valid signature; three independent matching answers for a proven unsigned delegation |
| Verified (DNS + public record) | Same, plus dated witness observations meeting local policy |
| Verified (DNS + HTTPS) | Valid signature; enclosed key matches the agreed unsigned-delegation TXT record and the publisher serves the corresponding JSON record |
| Invalid | Malformed supported record or binding, content digest mismatch, or failed signature |
| Revoked | Explicit revocation (empty `ph=`) through DNSSEC, or from any classified answer under a proven unsigned delegation, even if a timestamp predates revocation |
| Unable to verify | Unsupported version or algorithm, algorithm refused by local policy, missing, malformed, ambiguous or mismatched key record, conflicting newest observation, resolver or HTTPS failure, insufficient DNS assurance |
| Unsigned | No signature present in the selected binding and no malformed signature framing |

A verified result identifies the exact signing domain, not the file's delivery location. DNS + HTTPS corroboration MUST NOT be described as DNSSEC validation. A verifier MUST NOT describe a result as "post-quantum verified" as a whole: the signature algorithm is post-quantum, while the DNSSEC, Web PKI and TSA evidence used today generally rely on classical algorithms (see {{pq-security}}). Verifiers SHOULD report each of these separately.

## Results for people and software {#results}

| Summary | Detailed outcome |
|---|---|
| Verified | Verified (DNSSEC), Verified (DNS + public record), Verified (DNS, 3 resolvers) or Verified (DNS + HTTPS) |
| Not verified | Revoked or Invalid |
| Could not check | Unable to verify |
| No signature | Unsigned |

Present the summary together with the exact signing domain, when available, and the detailed outcome and confirmation method in accessible details. Explain a negative result in plain words (for example, changed bytes, malformed signature, or revoked key). Do not attribute malformed input to an inferred signer. Machine-readable results MUST include both levels, the reason, and the individual records with their domains and authorization details. An empty supplied sidecar, malformed block or exceeded framing limit is Invalid, never Unsigned. For the unsigned path report `resolvers`, and when checked report `witnesses` with dated match flags, `threshold` in seconds, `minWitnesses`, `firstSeen` and `onRecordSince` (UTC Unix seconds, absent or null when unknown).

Within correctly bounded framing, evaluate every record. Group records by exact canonical `d` when available. Within a domain, any verified record establishes that the domain has a verified signature; show each successful path without upgrading any other record. Keep all other records visible, including revocations. Count and show unparseable records, unsupported versions and unknown algorithms with their own outcomes; they cannot cancel another result or establish an identity. With no evaluable groups use Invalid for malformed records, Unable to verify for only unsupported records, and Unsigned only for genuine absence.

There is no merged authorization across domains. List verified domains first. When outcomes differ, verifiers MUST flag **mixed results**, including failures beside successes for the same domain; this is a qualification, not a fifth summary or an unconditional success for the file. If none verifies, lead with Revoked, then Invalid, then Unable to verify. Preserve the domain groups and per-record results in machine-readable output. A claim that all records verified requires a nonempty set with every record verified.

A caller MAY supply an expected domain independently of the file. Apply {{domain-names}} and compare exactly: no suffix, parent, subdomain, display-name, URL or lookalike equivalence. Report whether that domain has a verified record. Only its result can satisfy the request; other successes remain separate. If no supported record names it, explicitly report **no record from the expected domain** as a mismatch, never Verified for that expectation. Preserve absence, unsupported input or framing errors as such; do not turn a mismatch into a claim that another domain's signature is invalid.

SDPP does not prove that the signature set is complete: signatures may be removed. Multiple signatures authenticate the same `C` independently only when they use the **same binding and protected-byte definition**. A detached signature of a full signed PDF is not invariant when embedded metadata is added to that PDF.

# Detached Binding

Every core verifier MUST support the `detached` binding. The protected bytes `C` are the entire unmodified content file. A separate sidecar contains 1 to 16 SDPP record lines, each followed by one LF (`0x0A`); no blank lines, other bytes, or alternate line terminators are permitted. Each line MUST be printable ASCII and at most 131072 octets, including evidence and excluding its LF, and the sidecar MUST NOT exceed 1048576 octets in total. The naming convention is `<filename>.sdpp`, but file names are not signed identity claims.

A detached-file signer and verifier operate on content bytes and supplied sidecar bytes only. Adding or removing a record in the sidecar does not change `C` or the validity of remaining records. A missing sidecar means there is no detached signature supplied; an explicitly supplied empty or malformed sidecar is invalid framing. No content upload or signing service is needed.

An embedded binding MAY be supported by a format-specific implementation. Embedded bindings MUST respect the size limits of this document, and MAY split a record across several container structures when a single structure is too small, provided reassembly is unambiguous. No publisher needs to distribute detached sidecars for files whose binding safely embeds signatures.

# Key Lifecycle

**Selector binding.** For a given signing domain and selector, a publisher MUST NOT publish different key material or change the signing algorithm. A non-revoked record MAY contain an initial retirement cutoff (`na`) or acquire one once. A publisher MUST NOT change or remove an existing cutoff except when revoking the key. Revocation replaces the fingerprint with empty `ph=` and omits `na`. A revoked selector MUST NOT be reactivated. Deletion is not revocation and does not release the selector for reuse. Rotation requires a fresh selector. Publishers SHOULD keep a private inventory of used selectors, keys and record changes. Publishers serving labeled records MUST save the original full fingerprint and location for each binding before any change.

**Rotation and planned retirement** are not emergency revocation. Provision the new key under a new selector and check its new file location before switching signers. Retain the key record and, if served, the matching JSON record for the old, uncompromised selector while earlier documents should verify. Retired private keys SHOULD be securely destroyed. To enforce a planned signing cutoff on a retired key without invalidating previously stamped documents, a publisher MAY append `; na=<unix>` to the non-revoked DNS record and add the corresponding integer `na` to its JSON record without changing the stem; signatures under that selector then verify only when an RFC 3161 timestamp establishes `T_high <= na`. A missing key record is **Unable to verify**, not proof of revocation. Moving to another algorithm is a rotation to a new selector. For long-lived archival documents on DNSSEC-signed domains, a publisher or archive MAY also embed archived DNSSEC evidence (`dns` + joint `tst`) per {{SDPPEVIDENCE}} before the key record is removed.

**Revocation** is an explicit, one-way withdrawal: replace the selector's DNS record with the same line and an empty `ph=` without `na` (for example `v=SDPP1; a=mldsa87; ph=`). Replace a served JSON file at the **prior** fingerprint's URL with the revocation in {{publisher-files}} for the original domain, selector and algorithm. Recover the path from the saved prior fingerprint or key. If neither is available, publishers MUST report the missing location and MUST NOT guess it or delay DNS revocation.

Once observed through secure DNS, or through a classified DNS answer for a confirmed unsigned delegation, this yields **Revoked** for every signature under that selector. A past `t`, an earlier trusted timestamp, an earlier `na` cutoff, or archived DNSSEC evidence cannot override live revocation. Emergency revocation has no timestamp exception. Never reuse or reactivate a revoked selector. Bogus or indeterminate DNS does not establish revocation.

A publisher or someone who obtains the private key can backdate `t`. Neither a current lookup nor a signature-only timestamp establishes historical authorization. Verified archived DNSSEC evidence ({{SDPPEVIDENCE}}) shows that a signature and an authenticated record authorizing its key existed together by `T_high`. It does not show that the record was still being served then, or that signing preceded a revocation. DNS caching and stale data can delay observation of revocation {{RFC8767}}. Cached or offline key verification MUST NOT be described as a fresh domain-key lookup.

Under the unsigned DNS profile, publishers MUST update the labeled record and request a fresh witness capture after each record change, including retirement and revocation. Revoke in DNS immediately; never wait for an archive. A witness does not replace DNS.

## Historical verification and evidence against repudiation

A separate, explicitly requested diagnostic MAY locate the original labeled record or its captures from a supplied key (including the enclosed `p`) or the original full fingerprint, even when DNS is unavailable or now returns a different key. Use the original `d`, `s` and digest; never substitute the current key or carry over trust, even on detecting selector reuse. Follow the same file checks and privacy requirements, including separate consent for publisher contact. Keep historical results and caches separate from live discovery. This diagnostic MUST NOT run as a fallback during verification, report domain authorization or change any live result.

The goal is cryptographic evidence against repudiation, not a legal guarantee. A live **Revoked** result does not destroy the evidence in a retained copy. Report the archived check separately; it cannot reverse the live decision. A stolen private key and a saved, still-valid DNSSEC signature can produce new evidence even after the key record changes. Publishers SHOULD keep DNSSEC signature lifetimes short where practical.

To preserve evidence of domain authorization independently of the publisher, retain the protected content, signature, DNSSEC chain (`dns`) and a trusted joint RFC 3161 timestamp (`tst`) as defined in {{SDPPEVIDENCE}}. With the applicable trust anchors and policies, an offline verifier can check the historical binding even if the website disappears or the domain expires. A live DNSSEC lookup or a timestamp over the signature alone does not preserve that evidence. Offline results MUST say that live revocation was not checked.

For unsigned DNS, a witness lets a reader compare a dated copy without contacting the publisher's website. Archives may omit or remove observations. A capture is neither a complete inventory of selectors nor proof of historical DNS authorization. It does not enable an offline domain check. In both profiles the file signature can be checked locally against the enclosed key. Retaining evidence supports accountability; it does not identify the person using the key or guarantee legal non-repudiation.

# Deployment and Privacy

Publishers SHOULD sign each unchanged resource version once, preferably after the last content-changing processing stage instead of once per request. Different resource variants with different protected bytes require separate signatures. For HTTP distribution {{RFC9110}}, SDPP protects the complete file after undoing applicable transport content codings, excluding HTTP headers, individual range fragments, and framing. A verifier processing range responses needs the complete reconstructed artifact. Signature insertion may require updating `Content-Length` and strong ETags. The `t` value is a signing-time assertion and does not serve as a delivery or download receipt.

The signing integration SHOULD make eligible publication scopes easy to configure. It MUST NOT indiscriminately authenticate user uploads, reflected responses, or unreviewed third-party documents as official publisher content. Restricting signing authority is an **operational** requirement; the DNS record alone cannot prevent misuse when an attacker obtains signing-key access or compromises the authorized signing pipeline.

Tools that store private keys SHOULD use the PKCS#8 {{RFC5958}} seed form defined for ML-DSA in {{RFC9881}}, encrypted with a passphrase (for example PBES2 with PBKDF2 and AES-256-CBC {{RFC8018}}), so that keys can move between implementations. The seed form is 32 octets; the expanded private key can be derived from it. A key file can also state the domain and selector the key signs for ({{key-files}}).

The verifier MUST process content locally. Send no document, content digest, signature or source URL to a resolver, publisher, witness or archive relay. DNS reveals the domain and selector to the resolver. A publisher or archive sees the requested domain and fingerprint prefix; the public record reveals the selector and normally the full key fingerprint. An archive relay using {{SDPPWITNESS}} receives the domain, selector and full public key fingerprint (`ph`, **not** `bh`). Requests reveal time and connecting network address. A repeated stem can link uses of one key across domains.

Offer a switch to suppress witness queries. Avoiding a direct request to the publisher's website does not make these lookups anonymous. DNS discovery MUST follow a user action or prior explicit opt-in. Publisher confirmation needs its own explicit permission. Never automatically fetch `u` or allow a document to select a resolver. A TSA or timestamp relay sees the timestamp imprint, request time and connecting network address, not the file. A recipient's preservation request requires separate consent. Looking up when the signing domain was registered ({{lookalike}}) reveals the domain to its registry, so file verifiers do so only after opt-in.

Publishers SHOULD share selectors across documents, not identify users or documents in selectors. Verifiers SHOULD deduplicate lookups and bound cache lifetimes by DNS TTL, HTTPS freshness and local policy. They MUST bound lookup count, aliases, bytes and time and avoid contacting private-network services on behalf of untrusted records. Both the DoH service and any cross-origin publisher confirmation must permit browser access.

Useful nonnormative deployment targets include one-time activation, one TXT record per signing key, zero document-by-document publisher actions, zero extra files for embedded bindings, no document-upload requirement, and one or fewer explicit verification actions after file selection. Such claims require measurement instead of presumption.

## Private key files {#key-files}

A signing tool needs a domain and selector as well as a key. A private key file MAY state them in a label: two lines and an empty line before the PEM-encoded key.

~~~
SDPP-Domain: example.org
SDPP-Selector: key1

-----BEGIN ENCRYPTED PRIVATE KEY-----
...
-----END ENCRYPTED PRIVATE KEY-----
~~~

This storage convention is optional. It changes no record, key record or verification result, and signers that keep keys elsewhere, for example in hardware, do not need it. Verifiers never read private key files. The requirements below apply only to tools that write or read labeled private key files.

A labeled key file is at most 16384 octets and contains exactly:

1. `SDPP-Domain`, a colon, one space and the signing domain;
2. `SDPP-Selector`, a colon, one space and the selector;
3. an empty line;
4. one PEM block of type `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` holding the key in the PKCS#8 form described above, with no headers or empty lines inside it.

Field names are case-sensitive. Lines end in LF or CR LF. Only line ends may follow the PEM block, and its last line may have none. The domain and selector MUST already meet the rules for `d` and `s`, including the owner name limit ({{domain-names}}). Readers MUST reject any other content, including a missing, repeated or reordered field, a byte order mark, other text or a second PEM block, and MUST NOT repair a name. They SHOULD report these errors before asking for a passphrase. Writers SHOULD use LF line ends.

A tool that signs with a labeled key file MUST use the domain and selector it states and MUST NOT accept others for that key. It SHOULD show the owner name, `<selector>._sdpp.<domain>`, before signing.

The passphrase does not protect the label. Anyone who can read the file can read the label, and anyone who can change the file can change it. The label authorizes nothing; only the key record does. A key record that matches shows only that the domain publishes this key under that selector; another domain can publish the same key.

Unless its DNS requests are turned off, a tool that signs with a labeled key file SHOULD look up the key record for the stated domain and selector before signing. If it does, it MUST NOT sign when the record names another algorithm or key, is revoked, or has a cutoff that has passed, and SHOULD NOT sign when the answer is ambiguous or malformed, or DNSSEC validation fails or is indeterminate. If no record is published yet or no resolver can be reached, it MAY sign with a warning: a new key can sign before its record is published. If the record has a future cutoff, the tool SHOULD warn that signatures under that key will verify only with a qualifying trusted timestamp. This lookup reveals the domain and selector to the resolver. Choosing or displaying a key file MUST NOT cause a lookup.

General PEM tools may ignore or drop the label: keep it when copying or converting a key.

# Security Considerations

## Unsigned DNS and the trusted resolver

DoH protects the channel to a trusted resolver, not the origin of unsigned DNS data. Three independently operated resolvers reduce exposure to a single erroneous or spoofed answer. They cannot protect against common authoritative DNS compromise, shared infrastructure or a compromised delegation. One operator can deny service by reporting a revocation. A witness can expose a discrepancy with an earlier observation but can also omit or misdate a capture.

The channels are also not fully independent because Web PKI domain validation itself relies on DNS. An attacker able to control the unsigned DNS answers seen by a certification authority could obtain a certificate for the signing domain and then serve a forged HTTPS line. Multi-perspective issuance corroboration {{CABFBR}} makes such attacks harder but does not remove them. DNSSEC removes this dependency.

DNSSEC authenticates DNS records under its chain of trust but does not protect against compromise of the domain's authoritative DNS administration, registrar, DNSSEC signing keys, or SDPP signing private key. DNSSEC validation failures MUST result in inability to verify, not insecure retry. A verifier policy requiring DNSSEC is RECOMMENDED for high-stakes decisions.

## Post-quantum considerations {#pq-security}

ML-DSA is designed to resist attacks by quantum computers, and SHA-512 is used for every hash. An attacker who records signed files today and later obtains a cryptographically relevant quantum computer cannot use it to forge a valid SDPP signature for a key it does not hold.

The rest of the chain is weaker today. DNSSEC, the Web PKI and the TSAs commonly used for RFC 3161 tokens rely on classical algorithms such as RSA and ECDSA. An attacker with such a computer could forge DNSSEC answers, TLS certificates, or classical timestamp tokens at the time of verification, and so make a key of its choosing appear authorized or a signature appear older ("harvest now, forge later" applied to authorization and time evidence instead of the signature itself). SDPP limits this exposure in three ways: the signature algorithm is post-quantum from the start; the key record commits to the exact key with SHA-512, so post-quantum DNSSEC or Web PKI can later be adopted without changing SDPP; and timestamp renewal allows evidence to move to a post-quantum TSA. Verifiers therefore report the signature algorithm, the authorization path, and the time evidence (authority and validity) separately, and do not label a result as post-quantum as a whole.

ML-DSA signing uses fresh randomness by default (hedged signing), which reduces exposure to fault and side-channel attacks on the signer. The deterministic variant is suitable for test vectors. ML-DSA signatures are strongly unforgeable; no additional checks of key or signature encodings are needed beyond the length checks above and ML-DSA verification itself.

## Authority separation and compromised hosting {#authority-separation}

Publishing ordinary website content is different from authorizing a SDPP signing key. DNS publication can keep that authorization separate from web content hosting when the DNS administrators, private signing keys, and web-publishing infrastructure are independently secured. This separation is **not automatic**: a publisher that stores its SDPP private key on a compromised web server, or signs all user uploads, can still produce authenticated malicious content. Implementations SHOULD protect signing keys and apply restrictive publisher authorization scopes. Do not interpret SDPP as proving an editorial approval process.

A forged document signed using an unrelated, deceptive, or lookalike domain can verify successfully for that **actual** domain. Clients MUST show or make clearly accessible the exact signing domain and MUST NOT imply equivalence to a brand, parent domain, or apparent source URL without an independent policy. Verifiers MAY also show informational signals that help expose lookalike domains ({{lookalike}}).

## Revocation and historical limitations

An empty `ph=` in a classified DNS answer withdraws authorization unconditionally, though DNS caches and stale answers {{RFC8767}} can delay its observation. On an unsigned delegation, a classified revocation from any consulted operator takes precedence over agreeing older records. An optional `na` cutoff on a live key record limits planned retirement to signatures stamped with `T_high <= na`, but never substitutes for emergency `ph=` revocation. The publisher's `t` can be backdated. Bare TSA evidence gives only an upper bound on when a signature existed and does not prove domain ownership at that time.

## Lookalike Domains {#lookalike}

This guidance is informational. A domain such as `examp1e.org` can legitimately sign for itself. Show the actual name next to the expected one. A local comparison with domains deliberately saved by the reader can highlight a changed character, swapped pair, confusable spelling or different top-level domain. These hints are not verification results. Do not silently create a browsing history. Offer controls to inspect, clear and disable any such memory. Keep only domain names and save dates on the device, never file identifiers or hashes. Leave storage off by default, particularly on private or shared devices. A saved name is not evidence of a previous verification.

Optional context includes the registration date of the registrable domain. An RDAP client can find the service using the longest label-wise match in IANA's bootstrap registry {{RFC9224}}, query the domain over HTTPS {{RFC7480}} {{RFC9082}}, and check the returned domain name and registration event {{RFC9083}}. Ignore public suffixes and tenants under private suffixes {{PSL}}: a provider's date says nothing about its tenant. Recent registration can merit a warning, but dates may be missing or misleading and older domains can change hands.

An optional lookup reveals the client's network address and time to the service. Consent and network limits apply as described under Deployment and Privacy. No notice or registration date changes a verification outcome.

## Hostile files and resource limits

Malicious files can exploit ambiguous parsers, unsigned interpretation-changing bytes, memory exhaustion, or network request amplification. Post-quantum records are larger than classical ones, so verifiers MUST enforce the size limits in this document before decoding or verifying. File bindings MUST define exactly which bytes are protected and MUST fail closed where excluded signature storage could alter rendered meaning. The core does not make files safe to render. For container-specific parsing, revision and interpretation limits see {{SDPPEMB}}. Verification cannot protect against a legitimate signer acting maliciously.

# Conformance and Extensibility

A **publisher** MUST meet the applicable requirements of {{publication}}. A **core signer** MUST implement the record format including signed `a` and `p`, at least one registered algorithm, signing input, and at least one binding. Publication can be managed separately from signing; an offline signer need not access the network.

A **core verifier** MUST implement version dispatch, both `mldsa65` and `mldsa87`, bounded parsing of the extensible unsigned evidence tail and size limits, mandatory DNS TXT (including `na` retirement cutoffs), both authorization paths, revocation, failure semantics, and the detached binding. Verifiers MAY implement witness lookups, lookalike-domain signals ({{lookalike}}), trusted timestamps and archived DNSSEC evidence. Verifiers MUST implement the domain, consent, transport and reporting requirements, including {{results}}. A core-only verifier without qualifying trusted time MUST return Unable to verify for an otherwise matching key with `na`, not ignore the cutoff. A **format-specific verifier** also implements the named file binding.

New signature algorithms are added through the registry in {{iana}}. An algorithm specification MUST define the `a` value, public key and signature encodings and lengths, and the signing and verification operations over the signing input `I`; it MUST NOT change the record syntax, key record, or binding rules. Future file bindings MUST define an unambiguous `F`, the precise protected bytes, record extraction/framing, maximum resources, and safeguards against unsigned interpretation-changing data. They MUST NOT add alternate identity mechanisms or DNS discovery methods as implicit dependencies. Incompatible core behavior requires a future version.

# IANA Considerations {#iana}

The `wit` evidence name is defined by {{SDPPWITNESS}}, which separately requests a registry of key record witness identifiers. This document does not request an evidence-name registry.

IANA is requested to register `_sdpp` for `TXT` in the **Underscored and Globally Scoped DNS Node Names** registry {{RFC8552}}, and `sdpp` in the **Well-Known URIs** registry {{RFC8615}} (URI suffix: `sdpp`; change controller: IETF; reference: this document; related information: fingerprint-derived filenames for labeled records and public keys). No new RR type or media type is requested.

IANA is requested to create a new registry, **SDPP Signature Algorithms**, with the registration policy Specification Required {{RFC8126}}. Each entry has the fields: Name (the `a` value, matching `alg-name`), Description, Public key length, Signature length, and Reference. The designated expert checks that the specification meets the requirements in the section on conformance and extensibility. The initial contents are:

| Name | Description | Public key | Signature | Reference |
|---|---|---|---|---|
| `mldsa65` | ML-DSA-65, pure, empty context {{FIPS204}} | 1952 | 3309 | this document |
| `mldsa87` | ML-DSA-87, pure, empty context {{FIPS204}} | 2592 | 4627 | this document |

## SDPP Binding Identifiers

IANA is requested to create the **SDPP Binding Identifiers** registry under Specification Required {{RFC8126}}. Each entry records one unique `F` (syntax in {{signing-input}}), description, placement and specification. The expert checks extraction, framing, resource limits, unambiguous identity and the safety requirements above. Registration does not establish production readiness. Initial entries:

| F | Description | Placement | Reference |
|---|---|---|---|
| `detached` | Any file | Sidecar | This document |
| `png` | PNG | Embedded | {{SDPPEMB}} |
| `jpeg` | JPEG | Embedded | {{SDPPEMB}} |
| `webp` | WebP | Embedded | {{SDPPEMB}} |
| `gif` | GIF | Embedded | {{SDPPEMB}} |
| `mp4` | MP4 | Embedded | {{SDPPEMB}} |
| `mov` | QuickTime | Embedded | {{SDPPEMB}} |
| `webm` | WebM | Embedded | {{SDPPEMB}} |
| `mp3` | MP3 | Embedded | {{SDPPEMB}} |
| `pdf` | PDF | Embedded | {{SDPPEMB}} |
| `docx` | Word | Embedded | {{SDPPEMB}} |
| `xlsx` | Excel | Embedded | {{SDPPEMB}} |
| `pptx` | PowerPoint | Embedded | {{SDPPEMB}} |
| `html` | HTML | Embedded | {{SDPPEMB}} |
| `js` | JavaScript | Embedded | {{SDPPEMB}} |
| `css` | CSS | Embedded | {{SDPPEMB}} |
| `json` | JSON | Embedded | {{SDPPEMB}} |

# Relationship to Other Standards

SDPP inherits domain identity, selector-based DNS key discovery, and DKIM-style fields from {{RFC6376}}. A browser uses DoH {{RFC8484}} to retrieve the TXT record. Unlike DKIM, SDPP publishes a fingerprint instead of a full key in DNS, signs the enclosed public key and binding identifier along with the exact protected-file digest, and uses three independent resolvers for an unsigned delegation. SDPP does not sign email headers or use email canonicalization.

HTTP Message Signatures {{RFC9421}} and HTTP Digest Fields {{RFC9530}} can authenticate messages and representations. Signed HTTP Exchanges {{SignedExchanges}} can make HTTP responses portable. SDPP targets a signature carried with a standalone file without reconstructing the original HTTP exchange. Whether a profile of those standards could meet the same deployment targets with less total complexity merits review.

C2PA {{C2PA}} provides signed content credentials with broader optional provenance capabilities. SDPP deliberately limits its problem to domain authorization and exact-byte integrity. SDPP does not assert that C2PA requires a server for every use, that C2PA detects AI authorship, or that SDPP provides stronger factual assurance. Embedded bindings do not replace native signature schemes such as ISO PDF digital signatures. DNS-based key discovery is also used elsewhere, e.g. {{RFC7929}}. New DKIM work, including post-quantum algorithms for DKIM, should be tracked for possible reuse without a dependency on unfinished proposals.

# Implementation Status

This section records the status of known implementations at the time of writing and will be removed before publication.

The open-source SDPP repository {{SDPPSOURCE}} provides BSD-3-Clause reference implementations in Go, Python, Rust, C#, Java and TypeScript. Machine-readable core vectors include `sdpp-test-vectors-02.json`, `sdpp-negative-vectors-00.json`, `sdpp-evidence-vectors-00.json`, `sdpp-witness-cases-03.json`, `sdpp-dns-assurance-cases-02.json` and `sdpp-keyfile-vectors-00.json` for labeled private key files {{SDPPVECTORS}}. Code and examples are not evidence of complete conformance or an independent security review.

Interoperability evaluation should include independent implementations, DNSSEC classification (including Opt-Out and indeterminate replies), publisher HTTPS, redirect and CORS behavior, setup cost, review of supported bindings, and comparison with existing standards.

# Changes since -05

Replaces the two publisher files with one strictly encoded JSON record containing the public key and its fingerprint. Preserves DNS, signature inputs, the filename stem and the use of the prior location for revocation. Captures of an older URL do not qualify at the new URL.

# Changes since -04

Defines labeled `.txt` and `.pub` files at paths derived from one SHA-512 public key digest. Specifies exact file, archive and identity checks, collision handling and the separate historical diagnostic. DNS records, selectors, signatures, private key files and protocol versions do not change.

# Changes since -03

Describes an optional label that lets a private key file state its signing domain and selector, and what a signing tool that uses it checks before signing. Identifies the private key of the reference test vector as a bare PKCS#8 block. Records, key records and verification do not change.

# Changes since -02

Simplifies unsigned DNS publication to the selector record, HTTPS publication and a confirmed witness capture. Removes the separate publisher-signed account of key transitions and its evidence pointer. Clarifies selector lifetime and retirement. The signed input, live verification outcomes and revocation format do not change.

# Changes since -01

Clarifies that files need not be published, recommends joint evidence for DNSSEC-aware signers, and describes recipient preservation and its limits. The wire format and live results are unchanged.

# Changes since -00

Recommends DNSSEC and requires publishers with proven unsigned delegations to confirm witness captures. Adds three-resolver agreement, optional `wit` pointers and two verification outcomes. Direct publisher confirmation requires separate consent. All sixteen embedded bindings, including PDF, are specified together. Neither the signing input nor the binding identifiers change.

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
wit-value = 1*16( lower / DIGIT / %x2D ) ":"
          1*128( ALPHA / DIGIT / %x2D / %x5F / %x2E )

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

key-record = %s"v=SDPP1; a=" alg-name fingerprint
fingerprint = %s"; ph=" [ hash512 [ %s"; na=" timestamp ] ]
record-file = "{" DQUOTE %s"v" DQUOTE ":" DQUOTE %s"SDPP1" DQUOTE
              "," DQUOTE %s"d" DQUOTE ":" DQUOTE domain DQUOTE
              "," DQUOTE %s"s" DQUOTE ":" DQUOTE selector DQUOTE
              "," DQUOTE %s"a" DQUOTE ":" DQUOTE alg-name DQUOTE
              ( active-key / revoked-key ) "}" LF
active-key = "," DQUOTE %s"p" DQUOTE ":" DQUOTE b64text DQUOTE
             "," DQUOTE %s"ph" DQUOTE ":" DQUOTE hash512 DQUOTE
             [ "," DQUOTE %s"na" DQUOTE ":" timestamp ]
revoked-key = "," DQUOTE %s"ph" DQUOTE ":" DQUOTE DQUOTE
base32-char = lower / %x32-37
stem = 4base32-char 4( %x2D 4base32-char )
public-filename = stem %s".json"

record-line = 1*131072( %x20-7E )
detached-file = 1*16( record-line LF )
~~~

Every signature line must match `versioned-record`; version 1 must also match `record`. Use `key-record` only in DNS and `record-file` for publisher files, direct confirmation and archive bodies. Canonical Base64 MUST round-trip to the same encoded octets. The `uri64` value MUST decode to a permitted ASCII URI and MUST re-encode identically.

# Filename Encoding Example

For the digest and filename calculation only, use the three ASCII octets `abc` (hex `616263`, no line ending), not a real key. Both hashing these octets and decoding the following `ph` give the same stem. The selector is independent. Long lines use {{RFC8792}} wrapping.

~~~
NOTE: '\' line wrapping per RFC 8792

ph=3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9R\
U1EI2Q86A4qmslPpUyknw==
s=key1
filename=3wxt-limt-mf5l-vtcb-one2.json
~~~

Changing only the low four bits of octet 13 leaves this filename unchanged but fails a full fingerprint comparison. Changing a high bit of that octet changes the filename. Neither change affects `s`.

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

The private key, in the seed-only PKCS#8 form of {{RFC9881}}, is the following bare PEM block:

~~~
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
~~~

This block is not a complete key file. A signing tool that uses the label of {{key-files}} needs these two lines and an empty line before it:

~~~
SDPP-Domain: example.org
SDPP-Selector: key1
~~~

The DNS TXT record at `key1._sdpp.example.org` is:

~~~
NOTE: '\' line wrapping per RFC 8792

v=SDPP1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9\
DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
~~~

The corresponding file at `https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.json` is `record-file` with `d` equal to `example.org`, `s` equal to `key1`, `a` equal to `mldsa87`, the entire Base64 `p` from the signature below, and the Base64 `ph` from the DNS line above. There is no cutoff. The exact bytes, including LF, are `https_body` of `mldsa87-detached` in `sdpp-test-vectors-02.json`. Renaming a downloaded file does not change its contents or reconstructed location.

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
; b=XgdhghcYk1WhI2Lrl1CdAwSU/KrQ6QcqJapaj/clh8wzCssXGzvv4xBw6k8fIJRD\
MN9tgTQNiQ1hS6VqVGJ25C2fN/Esrne9jfN+VMaiUd+A8IgPUP5bHUj84jQ9oePs8RIE\
Q9k5YGHU44mXghHdRGfL4MJEHdMHCD50iorPtR5U59intpmFdnMsDwCCij1snnK0F1fY\
GlyW9ok1u9GbfZp9IFXxxJWqBsP8F+8d418tBvYBJmg+ywQI1MeyH4g9+QdT+gjmP96K\
QNUvfLykVtZOMYn5etuH2DMeVPEMeGn/bbpGDEDnq25xyin1UFQHioNJPBJF8WPA4l8n\
WIWvBm0SekitlhLUU3lXpr1NPrBxHXW3yIZQCrSyWtOntXQedzJefnjW9IoK/CaM1QJF\
vR+AovyHiPZWBggRmue4oU0kh9BWJAIryE22WrJqwM2xDNlIs1Cz6EIUSSbJVyFx9tg/\
8RQWqGIgo2hfevN0JFiiZTz/xODUpuq6Q3VMoP5sXbUZfLi8It+OXA/ipcyHESh7BnPi\
IYaTo5GGswjnLuOXZ7OaAk4Qh5qNlVNTYRh+RGVpygpKBU+eCDLKDx6Cg92P7uJJrm0+\
unpajf5p8GXJBQAwXtfKyyScSOQm44GeAxLO6fKJU60a6LZRgtPvzgF4ftz6+SD4F1N5\
akMCcsBzX8gpvdXsfIfUd/HqD/ZSGde8DsGSP6VZmH+x03NNqZTUVNm2RJIIS6HljvwC\
eLo7PLC3NARnjklub1lsnHMMkYItEvXo8KX+DeW/BuyJrnablaEtoLaCczumGK4GUPnx\
/kqxTNWGMbpbr2Rdetb8h9K2fuMC0CCTaaP7soodvBO6gglZEtmffD2CN0rIIaPS7vPh\
28lvZkCESQtdWmmhpcZsFMg7cXTeu2+vo0lGnArcPF0gqIkAh1Vm8Ww0GVZa/LZXJ1a+\
CPwlfQpZqmM4YEiwEslV9bedaeC+N9mmfSxt+8pwt4iuSVDhHV0rAGbB0LHJldxw/utY\
nziwXRO00YTid/ZyLVGhRIBZ3ouje7hlG64dEaCXdqjI9yhW/L8QFM4uS508Rvv6Ef5H\
vsJ/WFrOrCbgAjS4nv8bd8Ypgu6gezzEVHzPcRRPlfN1f7PLtXLiusufO9wn/LnCeSSg\
No+JQZ4XRsgGWyCBZe38D6aSJq98lXCN4+CcwMHK5YDNq36F0BmV9/rD0sZAC5tgCO7m\
1kLSowOQJSPEBd9jnNVHtcrXV+J80ZRW5swQhDPccvwnI0G1moTtS88Q8aQ51eW1ZU2Q\
GzOGk3WAUogixOVa/Kbc73ALa/+Mq4U11z2utRYogtrpuJrfoQnZ/Pdbf3U9W5eQN2ZN\
FQ9TXquwEnU9+ux6bOwrnPRQXJ3tgLKaSoi6h9w1ylVDZKfn5jF+O+uxnJ/s35q8eAVk\
w8ZbXpLW24b2ebCxFEllPY0uXl9BAjDb5jxUgtvh0vKhJXZtMut1Ims1EXqtOmDYl/cP\
F7SkdHVtjEzHlN+oU/YDgMbeR6y2hrXaqM6jruZuXzJ8xPT5UA2EGthznu8yM0TKyi5s\
jh53JhMju8ibnIM41f03IreYG6zeNB+c/1aHQie4LFO1xSZkt0uP8DYsTIg4kPnLnCez\
c/ng1zybGjBQ35X28Y9OOaqlXiCd6NkJn4Aby4Jwg1LBON2a9/YA2tbRQyIiNvBGTng9\
TqvJWuB/d+6heZqUQu1mz6fvTXA0mpMNlk9XWuaxAaNgOLUWMPUdQgg1gO+a62jZa3d0\
3E5dnKVUgkYpSXwmGHQyIR34CnotpEeUTzI+cIrtLEQpMnVn9uF/JYVfyRFj9UCp0RRf\
OpmN3VEnU79naTFcBxENW2EQ9OcoVgSpoIKIEFdEp/jt7B5jUr7zJGeH4M2jvY0no0Fn\
m4zICuKKuiVkWpIZkjnVP65zRMjR300bictbYqh6ubKlOLYlf5j4BcUxzitCn8uKdnoN\
uPhMzfSrhQrdPKsEbvjjiNRrlBRTIV30SzlJklBRs/bAZVl21m2uGJMosV85onacqrko\
3Dvq+IFjTA9lIvEqthYE75EZPI1xOzJ/JVC0HkOdhyj5lpVXjlOwr08xjFIRw808Uz9u\
aembTjBN7cH8PWvx6s0m1x9zHHkbLSPI8cd/O+v8b3vcj1zi+JgA0qzkBsf9HHfQ46AC\
RxJbxBQX/9VOvX/Sbn3yrR5VeSVQfacaLEE/9+Y5QD/gd8MKKh4BUUKYKxSBzliuCCn2\
nDeNQ2m26v27Wk65KuY69IdlcHql3+ZhqsG4BGtGlpk1i8ieqsP3Zi8qRTiz7p5PbbI1\
/MR7ofOrCNNDfFXvHXrUNUpANiHihOmt7DUnwvcaD4chi3Aws2cUG6u6iWBCQr4a7kcX\
3x5pDfo9w9Ji0zuqYAZ9oBKg786wFT15VU4riqGwaeAKRi0a7JlklQKrX5vFMcDuK7Y7\
ie1bUa1o2O1ofMM7lYBoJV3J5PeZFfavgESqFzhbE1fI6itXvDn90TMT/XzYhzo+6kPU\
qmt2dD79gu4xi0EZIo0vvjjNkKs3l5alHCm5/Cna7C3e1OyGKwa1fNgEhWJd/y3ClnBp\
z64YkJXl/0IUp5vELs2T439Hcozz8NwGjOdoT7su18BTeEaQQ0Tu2G3kP6Hp4PnUWI4f\
Mjv98bdVMlEco5d11a2Pp55lJKdNwuu55GFcRhMqOmTFoF4631NBPMK4QCLeo8AWlS44\
tjtbCFJgKWChMYy9sSlAndWieVshqCio2Ku5CqOgkeoysrG4jrZ1/G1z0CQidHtFBC+l\
COMkp6IdVUmwBYbomnnY6xLpOc38gDbXo2kdAqP+H7NHd7vOl9f6t56xu9HpyhQeOHYg\
rDmUP1YRBgvVq9hRbIQFbVkaRSjGfD3jpaHgJ7dnqc+hgYMwj+Ax4+pJenatWAqUMlKz\
KhqgeTpfpi0hkzq4L2l+Ai7LfMXd4IiyTXb/x4ev38xrHNFN0Yd4jOthO52BGtjy57Ee\
ZqC+Bm1Wu967CSzMLWxcjPjR+F9tS4PRLkW2hQ3LnzRtgLWY9UTtPZDz4U5PvshkC1hh\
um4hrB35tNxF+2DVFQCaMoY4gf1NV3IU/UbU5Ec+nDGNjwuNFiAAO1rjLk9VIrX+hoQK\
zjyTvO0UszQSUwGYebYSJggFc4ZF3Op07a9FiX5gbmx2lNCphEEyY8yA92mS0bSU8B2+\
FVlhgkVT4hDd91bZqcuwpXutMSeRRyO/g0KySUImekoTcIh/BdVqcSkP8FK09fphD8pb\
+7zlBX5eWFtTESyXMv6K50Bq8Xycc3w5SCNdVCIVdzm91JtYahK2wHNm3sTZotweXmi9\
/axGdAi3M9TR4l8pO0dv7bB0YXKki9Kyngn/YD+RIVsrvuVc35UAFqEGICshdCJ/z3FP\
LLO16t+rc5VCMmYUf/uh4o6yQSFvmUKeR41xPO9sQtcxbylcYbr3QqbOqRXrnwcaFU5L\
Lm1ZjkKJmhlJIvzcScQQ0GQV6xTwonPp/couJZ67XjJ3jgUJRa8QsUwyC0dmcpjaN5sH\
ibqbeU+NskLdMqIK1VYok+lWG2FynY/kDdZzfh8v+e0rU6CV1zzxJ8dAF48kXsbeoOlh\
wO1KWFfSMAFsymm08EY5CSP40WAry4xPz+IiorvgaxSMjwlj3x4EigqOY5wWOxlEVrvB\
5hthsmm3ZuJlZAtIFKp2y8+fQq+pPfoI0ls5yA16YLOC4wyF5evJ1DWasHUvybBmueuq\
6CEngRuP7lMD5blEB8tY78NMqbKYaY5IS0onJFNSob8AA8AWy/LqFh39U700RDV+c5zr\
UhLptMiXwQ7ySg8Bg5TKCsFDmfPFSmDSojbDVeReh+F9KHWPl+Clp2Wk2b+64TkwEr3T\
sRL/D8gRXbZ77Yey88ILCRr4ZuwCwzYQt/7uLlSuX4G9gEYrkOoQSvwntQgDtJh3n5Xw\
i50Cr5NNa5zPsGzH5w5Pu/Cyav1DHmM5sjX66HYx3wPwazcSuCAfLcHpf9RjruA48Uxe\
EZ8QsAqBtg1IDjZ7jHPPbbM0fte72DIqyCVfbmD2OVNxtQxEJAX93bPvv4xkU7i/LJjb\
mRkHN6ld96ebLg75WQyU9wbrdqWm1A0qHWEJPux2XhI/MclRwr66YNpxDG5U+s4JfZHh\
Ij8q4giQm2hfeGHYxO1XC1OoYlXuahw9w/hrf3LnhwKA+1Q9R4Hskl8y/4212RmIlucI\
i0ZNLP5yYNo6N2Bptl+v/x6kDe6WnbqqskpFedDcqCy5i17Z6cLcM7icXivjT0punNwU\
Sbho8CGaGXrPO2CcleX5o29lAQZpdnhoqGeqvXbkuDJsHu/aGNR/zsfpEvQ24mqSO/Ui\
PbfpCqXmduLMluPGevTfvYQf99yQczS8OUzjBwLxeLDLP/yhLld7nAhf8R15wDoKqUSt\
Ba0M0kOrzXj7tkiM/xCfF/Vn+ehu/gntZW5dZ7ugm5XtE8cCArrXI3vfnssSNL1C00Kr\
eIqU+oYFyDJGfSjtNBwOOW9iAM0y3HL04j3XuFpWLamyXoOa95RElwYczOyM/1LSuuS5\
kqfOx/w8t8TrKp+2wakQV31dVJ9G6d5LgJw4j+yPgZThbGsXGauG6xh2q0XLIeIUFkRG\
+SVfn52/lm1p3BzFS+3NnIH/BadwZmcRw3vt4fYov9tRWdlFW/YPWgKzK//9TvJ8RNcm\
qyYjLlN5/evdl91ZAFeyziEub9Wxu1v5krEI+zlADZNWhCpGix/UH92uh3w+za9UsDlx\
UtSPF+Mzw4qsHTWR3BUQdUoJhpCEk+gmaqePWhZstihPJAiTw38shzCGsYeB8WJPyAy/\
ZIt/jdXxajhVk+3OpDrTZ/7mNSK1Kz4G7m21/t+IKhMpw0eV11dYHEztq0u56aCRZOs+\
9qiXbzehRah3dRS4UfjcRprzfMerb7jx8UYDRMXa+xvDo5Yd5RRMgfBuX9cF4FwIUN83\
Oum2IEh8GWZi3tzV0hKlzExQbcsspXn0aGasDAMK5HQfv/DEKn9dZgOeQ6cCqc3T+m77\
XuQNP6VcDfo9fDl4yhdyYEonTm9oA40UOyeZA9HfuppB8LXx3iPIdhoQ1tgI0PoUyC6o\
vlSCFQOxkP5trpAoiMd2a2Z3qg0FdUKXgV9/ks4kgtGEQRjl1g4w0zoWk71EDtcQoQ50\
39wOoj82+gAKDD6bOGgOPdpeecwLu7VhTgkuA+GavIs0zkWQ/qoYXZgPcCdwRvzpudgU\
JasByae6RJddPItnbH52N8RZDKmmYJWvTab9IY8o+T3a35qJSc96e16+nBDjEbJlFMsx\
nzubx/sI2EvLgRgLujNUl+EoIUTfSk9/muNYn3j/LACgp6CD6YYZiDxYGX6dC8RsymKs\
BQJKlesynfJ0i+j6ZZdSbJlHuQnvMm+ITX7yVYXpGfhabRBkGkMhs/7ByjOc0/57pBFK\
j8tDS8Uv5ChcaBJqjtjaH74wJOFftY4+QbiPT5hZBHwiPIkYo7FxQC7tjYmdTuGv02yi\
ssP0UqdIVbR7QcQkWcR8di0MJCrTFNyZd0A3rFv2F/KqDkrJabiWWOW2Ykk6yxW0Bsp9\
OrY7OjeJqbmP9R8GHlinZdZzbAqhz5wOUuO2ZZqBXQjvAoZEs+KOR6GVSiPT7QyQFWOO\
VNdTt3k7kt0wYETFxuFSqJEwuJb+4VpEfEt0fpo54L7HxGKiumA50IoftY7KzqZtBmFd\
5rvcPCs02kdjuueRo1PFAZ7QVWdAEmU+Sv7KuRIhX50L+0OWQI9mSq0Svj8SPBlqQha9\
mKkAi4bjXwBOxL6Vu/e0qhpGy0t/uDETAW8fYEIv0XI5n+Mo684HiRpXoVdaWJQs310O\
lgPPBOhjFsTd35neTtfTS0u945QO+vu3K69esW7mXxzGW7yN+mGPDEhcSVMRIR4ey+Ab\
TT2BqFPpS3j/hqHPRY4ANcN8Xjrhy2dXMKGyqXTEm9pYpS6H09wmG+JoMQ66dJsgQyrZ\
FmFKosiUh7blJcpn6iU+DpUqcn6yeYbTB+xkcz+Nvt08eg6Rf4mmVTq4UwSw4CfBFcDE\
ai8SDL42ZZt/tLryDyze5xEXdNoWedzmEiM/Tldkbn6FFxwlXou84useIyxFZobB0eLy\
+wcrQkb1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAECAwQGSEsMQ==
~~~

The same values, an ML-DSA-65 record with a `u=` field, encrypted and other private key forms, and the negative cases are in the accompanying machine-readable vectors {{SDPPVECTORS}}. `sdpp-timestamp-example-00.json` supplies a test-only TSA root, a direct token over this signature, a renewal token over that token, and the expected original and renewed times. With that root, the stamped and unstamped forms have the same domain result; only the stamped form establishes trusted time. Without independent trust configuration the embedded certificates alone establish no time. Required negative cases cover algorithm mismatch between the record and the key record, unknown algorithms, fingerprint mismatch, incorrect key and signature lengths, oversized records and files, too many timestamps, invalid version envelopes, changed content or signed fields, ambiguous, revoked and unconfirmed-revocation key records, and DNSSEC failures.

# Acknowledgments

The design builds on the work of the DKIM community and the existing Internet cryptography, DNS, and post-quantum standards communities.
