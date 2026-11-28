---
title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
abbrev: "SDPP Core"
docname: draft-lavista-sdpp-04
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-11-26
workgroup: Individual Submission
pi: [toc, sortrefs, symrefs]
author:
  - name: Juan Lavista Ferres
    ins: J. Lavista Ferres
normative:
  RFC2119:
  RFC8174:
  RFC6376:
  RFC8463:
  RFC8032:
  RFC3161:
  RFC5816:
  RFC5652:
  RFC5280:
  RFC4648:
  RFC5234:
  RFC7405:
  RFC1034:
  RFC1035:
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
  RFC8552:
  RFC9110:
  RFC9525:
  RFC8615:
  FIPS180-4:
    title: Secure Hash Standard (SHS)
    author:
      - org: National Institute of Standards and Technology
    date: 2015-08
    target: https://doi.org/10.6028/NIST.FIPS.180-4
informative:
  RFC5863:
  RFC7929:
  RFC9421:
  RFC9530:
  RFC8767:
  RFC7942:
  RFC8932:
  WebCrypto2:
    title: Web Cryptography Level 2
    author:
      - org: World Wide Web Consortium
    target: https://www.w3.org/TR/webcrypto-2/
  C2PA:
    title: C2PA Technical Specification
    author:
      - org: Coalition for Content Provenance and Authenticity
    target: https://spec.c2pa.org/
  SDPPPDF:
    title: "Simple Domain Provenance Protocol (SDPP): Experimental PDF Signature Binding"
    author:
      - name: Juan Lavista Ferres
    seriesinfo:
      Internet-Draft: draft-lavista-sdpp-pdf-00
  SignedExchanges:
    title: Signed HTTP Exchanges
    author:
      - name: Jeffrey Yasskin
    target: https://wicg.github.io/webpackage/draft-yasskin-http-origin-signed-responses.html
--- abstract

Simple Domain Provenance Protocol (SDPP) associates exact file bytes with a signing domain. Each signature carries the dedicated Ed25519 public key, which must match the key in the domain's selector-specific DNS TXT record. A DNSSEC-authenticated answer needs no publisher HTTPS lookup. For a confirmed unsigned delegation, the same key must also be obtained from a fixed HTTPS endpoint on the signing domain. An unknown or failed DNSSEC validation is not an unsigned delegation. Browser verifiers query a configured validating resolver using authenticated DNS-over-HTTPS (DoH) and check the file locally. An optional RFC 3161 token in the same record can independently establish when the signature already existed; it does not authorize the key. SDPP does not establish truthfulness, original authorship, AI generation, or editing history. This document defines the core protocol and detached binding.

--- middle

# Introduction

HTTPS authenticates a connection to a server, but that connection's authentication does not ordinarily travel with a downloaded PDF, image, or other file. A recipient of a copy may wish to know whether a recognizable Internet domain signed the exact content.

DKIM {{RFC6376}} already provides a practical architecture for associating a signature with a domain through a public key published in DNS. SDPP applies the same narrow idea to portable web content. **SDPP should be to web content what DKIM is to email.**

SDPP does not establish that a document is true or that a domain originally created it. It establishes that the protected bytes match a signature verifiable using a key discovered for the stated domain, subject to the stated DNS assurance and key-lifecycle limitations.

# Requirements Language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals.

# Design Principles and Non-Goals

The protocol is governed by four principles:

1. **DKIM for web content:** SDPP should be to web content what DKIM is to email.
2. **Adoption first:** Success is measured by how little effort it takes for millions of websites to authenticate their content, not by the number of provenance problems addressed.
3. **Reuse first:** Whenever DKIM has solved a problem SDPP needs to solve, reuse its approach unless there is a compelling reason not to.
4. **Infrastructure absorbs complexity:** Complexity belongs in infrastructure, not publisher or recipient workflows.

Version 1 has one signature suite. Every publisher publishes a DNS TXT record per selector; only publishers using an unsigned delegation need to serve a matching static public-key file. Recipients need neither an account nor an upload service. Neither the file's own key nor control of a website alone authorizes a key. The SDPP signing key is not the TLS certificate key.

SDPP intentionally excludes proof of original authorship, content truthfulness, identity of an individual author, AI-generated content labels, transformation histories, perceptual matching, watermarking, mandatory trusted timestamps, centralized trust lists, and a domain signing policy. A missing signature is not proof of falsity. The initial protocol does not define authentication of dynamic browser-rendered pages or their external dependencies.

# Model and Terminology

**Signing domain** (`d`): the Internet DNS domain whose signing key is named in the signature, not necessarily the hostname serving the file.

**Selector** (`s`): a name identifying a particular public key for that signing domain.

**Protected bytes** (`C`): the exact sequence of octets defined by a file-format binding as the content to authenticate.

**Binding identifier** (`F`): an ASCII label identifying the rules used to obtain `C` and extract the SDPP records.

**Signature record**: a canonical signed statement containing the domain, selector, public key, claimed time and content hash, followed by its signature and optional independently verifiable timestamp evidence.

**Publisher**: an entity authorized by the signing domain to sign content. A CDN or publishing pipeline can be its signing agent.

**Verifier**: an implementation that checks the content hash and signature locally using the enclosed public key, then checks whether the signing domain authorizes that key.

**Key-authorization path**: either a DNSSEC-authenticated TXT key, or a TXT key under a confirmed unsigned delegation corroborated by the signing domain's HTTPS key file.

**Trusted resolver**: a DNSSEC-validating recursive resolver selected by the verifier's application or local configuration, not by document contents. For a browser-hosted verifier, its identity and the client-to-resolver connection are authenticated using DoH over HTTPS.

A successful SDPP result is associated with the specific value of `d`. A verifier MUST NOT infer a different publisher from the delivery URL, filename, document appearance, or a parent/sibling domain.

# Version 1 Cryptographic Suite

Version 1 uses SHA-256 {{FIPS180-4}} and the DKIM `ed25519-sha256` suite {{RFC8463}}: PureEdDSA Ed25519 signs a 32-octet SHA-256 digest of the SDPP signature input. This construction is **not** Ed25519ph. Raw Ed25519 public keys are 32 octets and signatures are 64 octets {{RFC8032}}. Version 1 MUST NOT negotiate alternative algorithms.

Binary fields are encoded using canonical, padded Base64 with the standard alphabet {{RFC4648}}. Whitespace, nonzero unused pad bits, incorrect padding, and alternate Base64 alphabets MUST be rejected.

## Strict Ed25519 verification

Verifiers MUST check the following conditions **before** returning success, regardless of whether the cryptographic library's `verify()` method returns success:

* The public key `A` is exactly 32 octets; it decodes to a canonical, valid Ed25519 curve point and MUST NOT be a small-order point (equivalently, `[8]A` MUST NOT be the identity).
* The encoded signature is exactly 64 octets and splits into the encoded point `R` and scalar `S`, each 32 octets.
* `R` MUST decode to a valid, canonically encoded curve point and MUST NOT have small order (`[8]R` MUST NOT be the identity), even if the verification equation holds; `S`, interpreted as a little-endian integer, MUST satisfy `0 <= S < L`, where `L = 2^252 + 27742317777372353535851937790883648493` is the Ed25519 base-point order.
* The verifier MUST evaluate the cofactorless Ed25519 verification equation `[S]B = R + [k]A` with the SHA-512 challenge `k` defined by {{RFC8032}} for the received message. A cofactored-only or otherwise permissive verification result is insufficient.

These checks follow the strict point and cofactorless verification rules of {{WebCrypto2}}. Merely checking key and signature lengths is insufficient. Implementations need rejection cases for small-order public keys and signature points, noncanonical scalars, and invalid point encodings.

# Signature Record

The following is a **schematic** record; the placeholder fields are not valid Base64.

~~~
v=1; a=ed25519-sha256; d=example.org; s=key1; p=BASE64_PUBLIC_KEY; t=1795284000; bh=BASE64_DIGEST; b=BASE64_SIGNATURE
~~~

The order, tag spelling, punctuation, spaces, and encodings are fixed by version 1. Fields are separated by `; ` (semicolon followed by one ASCII SP); no other whitespace, line folding, or trailing semicolon is allowed. An optional `u` appears between `t` and `bh`. After the complete `b` value a signer or archive MAY append `; tst=BASE64_TOKEN` on the **same line**. The complete record, including every token but excluding the binding's framing, MUST NOT exceed 32768 octets. Unknown, duplicate or out-of-order fields are invalid, except that `tst` MAY repeat after `b`.

| Tag | Meaning | Presence |
|---|---|---|
| `v` | Protocol version, exactly `1` | Required |
| `a` | Exactly `ed25519-sha256` | Required |
| `d` | Lowercase ASCII signing domain | Required |
| `s` | Lowercase key selector | Required |
| `p` | Dedicated 32-octet Ed25519 public key, canonical padded Base64 | Required |
| `t` | Publisher-declared signing time, Unix UTC seconds | Required |
| `u` | Publisher-declared source URL, encoded as Base64url | Optional |
| `bh` | SHA-256 digest of protected bytes, padded Base64 | Required |
| `b` | Ed25519 signature, padded Base64 | Required |
| `tst` | RFC 3161 TimeStampToken over the decoded signature; not signed by the publisher | Optional; repeatable after `b` only |

`d` MUST be a lowercase DNS hostname with at least two labels; each label follows conventional ASCII hostname syntax, and internationalized domains use valid IDNA2008 A-labels {{RFC5890}} {{RFC5891}}. IP literals, trailing dots, non-ASCII Unicode labels, and invalid A-labels are rejected. `s` MUST be a single lowercase DNS hostname label. The complete DNS owner name (including `s`, `_sdpp`, and `d`) MUST fit DNS wire-format limits {{RFC1035}}. A selector MUST NOT identify different key material over time.

`t` MUST be an unpadded decimal representation of an integer in the range 0 through 253402300799 (no leading zeros except `0`). It is a **publisher assertion**, not an independently trusted timestamp. Future-dated records MAY be flagged separately from cryptographic validity.

If `u` is present, its value is the canonical unpadded Base64url encoding {{RFC4648}} of an absolute ASCII HTTP or HTTPS URI {{RFC3986}}. The decoded URI MUST have a nonempty host and no userinfo; it MAY have a path, query, or fragment. The signer SHOULD omit credentials, tracking tokens, and private query parameters. The verifier MUST NOT normalize or automatically retrieve this URI. Its host does not confer signing identity and need not equal `d`.

`p` is covered by the signature and MUST pass the strict public-key checks. It is not evidence that the domain authorized the key. `bh` MUST decode to exactly 32 octets. `b` MUST decode to exactly 64 octets. The complete normative syntax appears in Appendix A.

## Version dispatch

A binding first identifies bounded printable ASCII lines, at most 32768 octets for **every** version. A line MUST match `versioned-record` in Appendix A: `v=` followed by a nonzero decimal version of one to four digits, with no leading zero, followed either by end of line or by `; ` and at least one printable octet. For example, `v=2` and `v=9999; future` are unsupported; `v=0`, `v=02`, `v=10000`, and a delimiter with no remainder are invalid. A well-framed unsupported version is **Unable to verify** without applying the version 1 grammar or doing any lookup. Version 1 fixes the algorithm: a different `a` in a `v=1` record is **Invalid**, not a future suite. Neither failure triggers a lookup.

# Signing Input and Protected Content

Each file-format binding specifies an exact protected byte sequence `C` and an ASCII binding identifier `F`. Binding identifiers consist of 1 to 32 lowercase ASCII letters, digits, and hyphens and MUST begin with a letter. The core binding identifier is `detached`; the experimental PDF binding {{SDPPPDF}} uses `pdf`. New bindings require a specification defining their byte extraction and signature framing; they MUST NOT change the core cryptography or key-discovery rules.

Define:

~~~
H = SHA-256(C)
R = canonical signed portion through the empty "b=" (no evidence)
I = ASCII("SDPP1") || 0x00 || ASCII(F) || 0x00 || ASCII(R)
M = SHA-256(I)
S = Ed25519.Sign(private_key, M)   // pure Ed25519
bh = Base64(H)
b = Base64(S)
~~~

`||` means exact octet concatenation. All fields from `v` through `bh` and the literal `; b=` are signed. Neither the Base64 signature value nor anything after it (including the delimiter before `tst`) is part of `R`. Appending or removing a timestamp does not require the private key and does not change `b`. The binding identifier prevents a record signed for one byte-extraction rule from being reused under another. Implementations MUST NOT perform newline normalization, Unicode normalization, perceptual processing, image re-encoding, PDF rendering, or automatic correction of protected bytes.

The binding MUST ensure that excluding signature storage cannot allow unsigned data to change the content that the recipient interprets. This is a safety property of each binding, not a new core feature.

# Optional RFC 3161 Timestamps

The timestamp is independent evidence about the **signature**, not a second signature by the publisher. After computing `b`, a publisher MAY request a timestamp from a time-stamping authority (TSA) of its choice under {{RFC3161}} as updated by {{RFC5816}}. Set `messageImprint.hashAlgorithm` to SHA-256, `hashedMessage` to `SHA-256(Base64Decode(b))` (exactly 64 input octets), and `certReq` to TRUE. Do not send the file, `bh`, the Base64 text of `b`, or `t`. A requester SHOULD use a fresh nonce and MUST check the granted response against its request, including the nonce if present. Append the canonical padded Base64 of the binary CMS `TimeStampToken`, **not** the `TimeStampResp` wrapper, as `tst`. Request the certificates needed for offline validation; the recipient independently selects the trust anchor.

Verification of trusted time is OPTIONAL; recognizing the bounded evidence syntax without changing the publisher signing input is REQUIRED. After validating the content digest and Ed25519 signature, a timestamp-capable verifier evaluates each token independently:

1. Decode canonical Base64 and parse the CMS SignedData {{RFC5652}} containing `TSTInfo`. Require a SHA-256 message imprint matching the decoded `b`, not the publisher's date or the file hash.
2. Verify the CMS signature, signed content type and message digest, and the signing-certificate identifier (`SigningCertificate` or `SigningCertificateV2`) under {{RFC3161}} and {{RFC5816}}.
3. Validate a certification path {{RFC5280}} at `genTime` to a TSA anchor configured **independently** of the record. Certificates carried in the token do not confer trust. Require the TSA signer certificate's critical extended key usage to contain only `id-kp-timeStamping`; require the certificates in the path to be valid at `genTime`. Use an acceptable signature and key-strength policy; MD5 or SHA-1 signatures and RSA keys under 2048 bits MUST NOT be accepted. A SHA-1 ESS certificate identifier is not a SHA-1 signature. Trust-anchor self-signatures are not part of path validation.
4. Report the **earliest** attested UTC second from passing tokens, identifying the TSA, separately from the publisher's `t` and the domain outcome. For this report, discard any fraction of the `genTime` second; any passing TSA in the same earliest second may be named. This is a time reported to second precision, not an assertion about the start of that second or about the accuracy of the TSA clock. Check certificate validity at the token time before reducing reporting precision. Certificate expiry after `genTime` does not by itself invalidate the token. No trust anchor or an unsupported token establishes no trusted time. Verifiers MUST NOT automatically fetch certificates, revocation data, or any URL from evidence. Local policy MAY use offline revocation information.

A `tst` field must be structurally delimited and have a nonempty value without spaces or semicolons. Within that framing, noncanonical Base64, undecodable CMS, an incorrect imprint, or an untrusted TSA invalidates **only that token**. Continue evaluating other tokens and the core signature. Do not reject a token solely because its certificate set is not in DER sort order. Anyone can remove this evidence. A trusted timestamp establishes that the signed statement existed **no later than** the attested time, not the exact signing or publication time, truth of the content, or domain ownership at that time. A token never rescues an invalid, unauthorized, or fully revoked signature.

# Public Key Discovery

## DNS key publication

**DNS TXT is required on both authorization paths.** As with DKIM {{RFC6376}}, the DNS owner name {{RFC1034}} is formed from the selector (`s`) and signing domain (`d`):

~~~
<selector>._sdpp.<domain>.
~~~

For example:

~~~
key1._sdpp.example.org. IN TXT "v=SDPP1; k=ed25519; p=BASE64_PUBLIC_KEY"
~~~

The key record contains exactly three ordered tags, separated by `; ` (semicolon and ASCII SP). The `p` value is canonical, padded Base64 encoding of a 32-octet Ed25519 public key; the empty value `p=` marks the selector as revoked. Multiple DNS character-strings in **one** TXT resource record are concatenated in order without adding separators. Different TXT resource records MUST NOT be concatenated. A verifier identifies candidate TXT records by their initial `v=SDPP1` tag; exactly one such candidate MUST exist for a selector. Missing, malformed, revoked, or ambiguous records MUST NOT authenticate content; unrelated TXT records MAY be ignored. CNAME aliases MAY be followed subject to bounded processing, with `d` remaining the signing identity and not becoming the CNAME target.

A publisher generates a dedicated signing key, publishes its TXT record, and signs approved content. If the TXT RRset is not DNSSEC-authenticated because the delegation is unsigned, the publisher MUST also serve the HTTPS confirmation file defined below. Neither path requires signing with a TLS private key.

The SDPP key MUST be generated independently of TLS and DKIM keys. Signing implementations SHOULD protect the private SDPP key separately from credentials that permit editing public website content. In particular, the mere ability to upload or change a publicly served file MUST NOT be sufficient to authorize creation of a SDPP signature or replacement of the DNS-authorized signing key. This last separation depends on actual deployment privileges and is not guaranteed merely by selecting DNS discovery.

Selectors SHOULD identify keys rather than documents, recipients, or users. No document, unrelated website, or HTTPS endpoint can substitute for the required DNS TXT record.

## DNS trust model

The verifier MUST distinguish **signature validity** from **assurance of the domain-to-key binding**. Version 1 permits two successful results:

* **Verified (DNSSEC):** The key RRset and any relevant alias chain are authenticated through DNSSEC, locally or by a trusted validating resolver over an authenticated channel. The verifier MUST match the decoded key to the signature record's `p` and MUST NOT contact the publisher's HTTPS endpoint on this path.
* **Verified (DNS + HTTPS):** The trusted validator establishes that the TXT answer is insecure due to an unsigned delegation. The verifier MUST obtain the HTTPS confirmation below and require the record, DNS, and HTTPS public keys to be byte-for-byte identical after decoding. Two out of three is never sufficient.

Publishers need not enable DNSSEC. A verifier MUST distinguish secure, legitimately insecure, bogus, and indeterminate outcomes {{RFC4033}} {{RFC4035}} {{RFC9499}}. An AD-clear answer alone is not evidence of an unsigned delegation. A validator can supply an explicit insecurity determination; a client of a validating wire resolver can use additional, bounded delegation checks. For example, identify the enclosing zone, obtain a parent-side NOERROR/NODATA response to a DS query for an actual zone cut, and establish that the denial comes from a secure parent. NSEC3 Opt-Out can legitimately clear AD even for such a denial {{RFC5155}}. A wire client relying on that denial can verify the covering proof with an authenticated parent DNSKEY {{RFC4034}}; the presence of an RRSIG alone is insufficient. An implementation unable to classify the relevant chain MUST report **Unable to verify**. Bogus, indeterminate, missing, revoked, ambiguous, or failed DNS results MUST NOT trigger publisher HTTPS or weaker DNS retries.

Verifiers MUST preserve the authorization path in machine-readable results and distinguish it in the user interface. An application MAY require DNSSEC as local policy. Neither path proves content truth or historical authorization.

## Publisher HTTPS confirmation

Only for a confirmed unsigned delegation and a matching record/TXT key, fetch `https://<d>/.well-known/sdpp/<s>.txt` ({{RFC8615}}). Use the exact validated signing domain and selector, default port 443, GET, normal HTTPS server certificate and hostname validation {{RFC9525}}, and no redirects, credentials, query, fragment, or referrer. Never use `u`, the download host, a CNAME target, or a URL supplied by a document. The signer MUST NOT reuse a TLS private key. The publisher MUST reserve this location for authorized key publication, not user uploads.

A successful response MUST be HTTP 200, media type `text/plain` (parameters permitted), containing exactly the canonical padded Base64 of the raw 32-octet public key, optionally followed by one LF or CRLF (at most 46 decoded body octets). No BOM, labels, extra whitespace, HTML, or certificate is allowed. A browser must be able to read a cross-origin response; `Access-Control-Allow-Origin: *` is suitable for this public, credential-free resource. On missing or invalid content, mismatch, TLS, HTTP or CORS failure, return **Unable to verify**. Neither an HTTPS key without DNS nor an embedded key alone authorizes a domain.

## DNS transport for browser verifiers

A browser-hosted SDPP verifier cannot ordinarily query arbitrary DNS TXT records through standard web JavaScript. A browser-hosted verifier performing network key discovery **MUST** use a configured trusted **DNSSEC-validating** resolver over authenticated DNS-over-HTTPS (DoH) {{RFC8484}}. The resolver location MUST be established by application or user configuration, **never** from the untrusted file, signature, `u` field, or an unverified DNS response. The verifier MUST authenticate the DoH service's HTTPS endpoint and MUST NOT silently fall back to plaintext DNS, an untrusted DoH service, or an HTTPS publisher key endpoint following failure.

An RFC 8484 DoH resolver transports ordinary DNS queries and replies, separately from any publisher HTTPS request. Each key lookup begins with QNAME `s._sdpp.d.`, QTYPE `TXT` (16), QCLASS `IN` (1). Browser implementations SHOULD use `application/dns-message` and MAY use a separately documented validating-resolver interface that supplies equivalent assurance. SDPP does not endorse a particular resolver.

The client MAY rely on its configured trusted validating resolver's DNSSEC status over the authenticated DoH connection. The DNS AD bit is evidence of DNSSEC validation **only** when obtained from a resolver the client trusts to validate and to set that bit correctly, over an authenticated channel {{RFC4035}} {{RFC6840}}. A verifier MUST NOT infer DNSSEC authentication merely because the DNS query was sent over HTTPS, or because the AD bit was present in an unauthenticated response. The absence of AD does not alone establish a DNSSEC-bogus result or prove the delegation is unsigned. Authenticated DoH protects the client-to-resolver channel against local interception; **it does not authenticate unsigned DNS RRsets end-to-end** {{RFC8484}} {{RFC8932}}.

The verifier SHOULD send no credentials or document identifiers to the DoH service, SHOULD use credential-free requests where supported, SHOULD minimize query metadata and use caching, and MUST NOT upload the document, document digest, or SDPP signature. The publisher's key owner name is the sole initial DNS query name, subject to normal alias resolution. Applications MUST bound network time, DNS response size, number of aliases, and total network lookups. Failure of one configured DoH service MUST NOT trigger an implicit downgrade to untrusted DNS or publisher-hosted key files. Non-browser verifiers MAY use a locally trusted system resolver or implement DNSSEC validation directly; they MUST apply the same assurance and failure semantics.

## Discovery failures and fallback

The following behavior is REQUIRED:

| DNS outcome | Verifier behavior |
|---|---|
| Authenticated DNSSEC-secure key equal to record `p` | Verified (DNSSEC) after signature verification; no publisher contact |
| Confirmed unsigned delegation and TXT key equal to record `p` | Verified (DNS + HTTPS) only after signature verification and exact publisher HTTPS key match |
| Explicit DNSSEC-bogus result or known validation failure | Unable to verify; no insecure fallback |
| Resolver timeout, SERVFAIL, connectivity failure, or unresolved DNS error | Unable to verify; no success inference |
| Exactly one well-formed key record with empty `p=` in a secure or confirmed unsigned answer | Revoked; no publisher contact, regardless of timestamp |
| No key, invalid key, or multiple SDPP key candidates | Unable to verify; not evidence of revocation |
| DNSSEC status not established, or any required key disagrees | Unable to verify |

HTTPS confirmation is a positive requirement on the unsigned path, not recovery from a DNS failure.

# Signing and Verification

## Publisher signing procedure

A conforming signer:

1. Selects a publisher-authorized content scope and a defined format binding.
2. Obtains the exact protected bytes `C` and binding identifier `F`.
3. Selects its SDPP signing domain and dedicated key; obtains the current publisher time and optional source URI.
4. Inserts the dedicated public key in `p`, computes `bh`, canonicalizes the record with empty `b`, computes the signature input, and signs it.
5. Inserts `b`, optionally obtains and appends timestamp evidence, and publishes the resulting artifact using the binding's rules.

Signing SHOULD occur once per unchanged resource version at publication time or after the final content-changing processing stage. A signing integration MUST NOT silently sign unreviewed third-party uploads, private documents, or request-reflected data using a publisher's official signing identity. Signing scopes can be configured by normal publishing paths, content buckets, or application policy; no SDPP-specific DNS policy record is required.

## Verification procedure

A conforming verifier:

1. Identifies a supported binding, extracts its bounded records and the protected bytes `C`, and rejects malformed binding framing.
2. Dispatches on the bounded version envelope and parses each supported record before any DNS lookup.
3. Computes SHA-256(`C`) once and compares it with `bh`. A digest mismatch is **invalid** and MUST NOT cause a key lookup for that record.
4. Strictly verifies the signature over `M` with the enclosed key. Failure is **Invalid** and MUST NOT cause a network lookup for that record. Success alone is not domain authorization.
5. Optionally checks inline timestamps. Independently resolves the mandatory TXT key, distinguishes full revocation from a missing key, and applies the DNSSEC or DNS + HTTPS path above. No required source can be ignored to obtain a match.
6. Reports each signature independently, including the signing domain, publisher-claimed time, domain result and, separately, any trusted time and TSA. Distinguish no token, a token not checked, and a checked token that established no trusted time.

The following outcomes are required semantically (exact display labels are not specified):

| Outcome | Meaning |
|---|---|
| Verified (DNSSEC) | Valid signature; domain-to-key association authenticated by validated DNSSEC |
| Verified (DNS + HTTPS) | Valid signature; enclosed key agrees with both unsigned-delegation TXT and authenticated publisher HTTPS |
| Invalid | Malformed supported record/binding, content digest mismatch, or failed signature |
| Revoked | Explicit full revocation (empty DNS `p=`) on a classified path, even if a timestamp predates revocation |
| Unable to verify | Unsupported version, missing, malformed, ambiguous or mismatched key, resolver or HTTPS failure, insufficient DNS assurance |
| Unsigned | No signature present in the selected binding and no malformed signature framing |

A verified result identifies the exact signing domain, not the file's delivery location. DNS + HTTPS corroboration MUST NOT be described as DNSSEC validation.

A file with malformed signature framing MUST NOT be reported merely as unsigned. An invalid or unsupported **individual** record MUST NOT suppress a valid independent record in a correctly framed set. A verifier MUST NOT hide a failed signature for an expected domain behind a successful one for another domain. If the application has a user-specified expected domain, it MUST compare the exact canonical `d` value; implicit parent, sibling, or lookalike domain equivalence is prohibited.

SDPP does not prove that the signature set is complete: signatures may be removed. Multiple signatures authenticate the same `C` independently only when they use the **same binding and protected-byte definition**. A detached signature of a full signed PDF is not invariant when embedded metadata is added to that PDF.

# Detached Binding

Every core verifier MUST support the `detached` binding. The protected bytes `C` are the entire unmodified content file. A separate sidecar contains 1 to 32 SDPP record lines, each followed by one LF (`0x0A`); no blank lines, other bytes, or alternate line terminators are permitted. Each line MUST be printable ASCII and at most 32768 octets, including evidence and excluding its LF. The maximum sidecar size is therefore 1048608 octets. The naming convention is `<filename>.sdpp`, but file names are not signed identity claims.

A detached-file signer and verifier operate on content bytes and supplied sidecar bytes only. Adding or removing a record in the sidecar does not change `C` or the validity of remaining records. A missing sidecar means there is no detached signature supplied; an explicitly supplied empty or malformed sidecar is invalid framing. No content upload or signing service is needed.

An embedded binding MAY be supported by a format-specific implementation. No publisher needs to distribute detached sidecars for files whose binding safely embeds signatures.

# Key Lifecycle

**Rotation** is not revocation. Provision the new key under a new selector before switching signers. Retain the TXT record and, for unsigned DNS, the matching HTTPS file for the old, uncompromised selector while earlier documents should verify. Retired private keys SHOULD be securely destroyed. A missing key is **Unable to verify**, not proof of revocation.

**Full revocation** is an explicit, one-way withdrawal: publish the single selector TXT record with empty `p=`. Once observed through secure DNS or a confirmed unsigned delegation, this yields **Revoked** for every signature under that selector. A still-present HTTPS key, a past `t`, or even an earlier trusted timestamp cannot override it. No time-based revocation cutoff (`r=`) is defined. Never reuse or reactivate a revoked selector. Bogus or indeterminate DNS does not establish revocation.

A publisher or someone who obtains the private key can backdate `t`. Current (or cached) domain authorization does not prove historical authorization, even when a TSA independently establishes that the signature already existed. DNS caching and stale data can delay observation of revocation {{RFC8767}}. Cached or offline key verification MUST NOT be described as a fresh domain-key lookup.

# Deployment and Privacy

Publishers SHOULD sign each unchanged resource version once, preferably after the last content-changing processing stage, rather than once per request. Different resource variants with different protected bytes require separate signatures. For HTTP distribution {{RFC9110}}, SDPP protects the complete file after undoing applicable transport content codings, not HTTP headers, individual range fragments, or framing. A verifier processing range responses needs the complete reconstructed artifact. Signature insertion may require updating `Content-Length` and strong ETags. The `t` value is a signing-time assertion, not a delivery or download receipt.

The signing integration SHOULD make eligible publication scopes easy to configure. It MUST NOT indiscriminately authenticate user uploads, reflected responses, or unreviewed third-party documents as official publisher content. Restricting signing authority is an **operational** requirement; the DNS record alone cannot prevent misuse when an attacker obtains signing-key access or compromises the authorized signing pipeline.

The verifier MUST process content locally. Neither resolver nor publisher receives the file, digest, or signature. DNS reveals the domain and selector to the resolver. On the unsigned path, the publisher can also observe the selector, client network address, and verification time. Discovery MUST follow a user action or prior explicit opt-in that covers these contacts. Never automatically fetch `u` or allow a document to select a resolver.

Publishers SHOULD share selectors across documents, not identify users or documents in selectors. Verifiers SHOULD deduplicate lookups and bound cache lifetimes by DNS TTL, HTTPS freshness and local policy. They MUST bound lookup count, aliases, bytes and time and avoid contacting private-network services on behalf of untrusted records. Both the DoH service and any cross-origin publisher confirmation must permit browser access.

Useful nonnormative deployment targets include one-time activation, one TXT record per signing key, zero document-by-document publisher actions, zero extra files for embedded bindings, no document-upload requirement, and one or fewer explicit verification actions after file selection. Such claims require measurement rather than presumption.

# Security Considerations

## Unsigned DNS and the trusted resolver

DoH protects the channel to a trusted resolver, not the origin of unsigned DNS data. On the unsigned path, substitution of a DNS key alone is insufficient: the signing domain must serve the same key over certificate-validated HTTPS. The two sources may share administrative control; this is not a guarantee of independent operators or protection from compromise of both channels, a trusted validator, the Web PKI, or the SDPP signing key.

DNSSEC authenticates DNS records under its chain of trust but does not protect against compromise of the domain's authoritative DNS administration, registrar, DNSSEC signing keys, or SDPP signing private key. DNSSEC validation failures MUST result in inability to verify, not insecure retry. For high-stakes publication, DNSSEC deployment and a verifier policy requiring DNSSEC are RECOMMENDED, but are not baseline adoption requirements.

## Authority separation and compromised hosting

Publishing ordinary website content is different from authorizing a SDPP signing key. DNS publication can keep that authorization separate from web content hosting when the DNS administrators, private signing keys, and web-publishing infrastructure are independently secured. This separation is **not automatic**: a publisher that stores its SDPP private key on a compromised web server, or signs all user uploads, can still produce authenticated malicious content. Implementations SHOULD protect signing keys and apply restrictive publisher authorization scopes. Do not interpret SDPP as proving an editorial approval process.

A forged document signed using an unrelated, deceptive, or lookalike domain can verify successfully for that **actual** domain. Clients MUST show or make clearly accessible the exact signing domain and MUST NOT imply equivalence to a brand, parent domain, or apparent source URL without an independent policy.

## Revocation and historical limitations

An empty `p=` record withdraws authorization, but DNS caches and stale answers {{RFC8767}} can delay its observation. An unsigned TXT revocation is not authenticated end-to-end: interference can deny service but cannot produce a positive result. The publisher's `t` can be backdated. Optional TSA evidence gives an upper bound on when a signature existed; it does not provide archival domain-key history, survive full revocation as a domain authorization, or prove original creation. The TSA sees a hash of the signature and the request time during issuance; readers need not contact it.

## Hostile files and signature coverage

Malicious files can exploit ambiguous parsers, unsigned interpretation-changing bytes, memory exhaustion, or network request amplification. File bindings MUST define exactly which bytes are protected and MUST fail closed where excluded signature storage could alter rendered meaning. The core does not make files safe to render. PDF-specific parser, revision, and visual interpretation risks are addressed in a separate experimental PDF binding {{SDPPPDF}}. Strict Ed25519 checks reject degenerate public keys and noncanonical signatures but cannot protect against a legitimate signer acting maliciously.

# Conformance and Extensibility

A **SDPP core signer** MUST implement the record format including signed `p`, applicable key publication rules, signing input, and at least one binding. A **SDPP core verifier** MUST implement version dispatch, strict key and signature checks, bounded parsing of inline evidence, mandatory DNS TXT, both authorization paths, failure semantics, and the detached binding. Obtaining and validating trusted timestamps are optional. A **browser-hosted network verifier** MUST use authenticated DoH to a configured trusted validating resolver. A native verifier MAY use another adequately trusted validating interface. A **format-specific verifier** also implements the named file binding.

Future file bindings MUST define an unambiguous `F`, the precise protected bytes, record extraction/framing, maximum resources, and safeguards against unsigned interpretation-changing data. They MUST NOT add alternate identity mechanisms, signing algorithms, or DNS discovery methods as implicit dependencies. Incompatible core behavior requires a future version. This specification does not create feature negotiation or a new algorithm registry.

# IANA Considerations

IANA is requested to register `_sdpp` for `TXT` in the **Underscored and Globally Scoped DNS Node Names** registry {{RFC8552}}, and `sdpp` in the **Well-Known URIs** registry {{RFC8615}} (URI suffix: `sdpp`; change controller: IETF; reference: this document; related information: selector-specific HTTPS key confirmation). These are proposed registrations. No new RR type or media type is requested.

# Relationship to Other Standards

SDPP inherits domain identity, selector-based DNS key discovery, and DKIM-style fields from {{RFC6376}}; the Ed25519/SHA-256 construction follows {{RFC8463}}. A browser uses DoH {{RFC8484}} to retrieve the TXT record. Unlike DKIM, SDPP signs the enclosed public key and binding identifier along with the exact protected-file digest, and requires publisher HTTPS confirmation for an unsigned delegation. SDPP does not sign email headers or use email canonicalization.

HTTP Message Signatures {{RFC9421}} and HTTP Digest Fields {{RFC9530}} can authenticate messages and representations. Signed HTTP Exchanges {{SignedExchanges}} can make HTTP responses portable. SDPP targets a signature carried with a standalone file without reconstructing the original HTTP exchange. Whether a profile of those standards could meet the same deployment targets with less total complexity merits review.

C2PA {{C2PA}} provides signed content credentials with broader optional provenance capabilities. SDPP deliberately limits its problem to domain authorization and exact-byte integrity. SDPP does not assert that C2PA requires a server for every use, that C2PA detects AI authorship, or that SDPP provides stronger factual assurance. ISO PDF digital signatures and their trust models must be compared in the PDF binding, not replicated in the core. DNS-based key discovery is also used elsewhere, e.g. {{RFC7929}}. New DKIM work should be tracked for possible reuse without a dependency on unfinished proposals.

# Implementation Status

Reference positive signing data and adversarial Ed25519 rejection cases are supplied as machine-readable test vectors accompanying this specification. Independent implementations, comprehensive DNS interoperability testing, and external security review are needed before production-scale deployment. The detached binding provides a minimal interoperability baseline.

PDF embedding is addressed in a companion experimental document. It is not required for core conformance, and its compatibility and security properties require evaluation against multiple PDF parsers and an adversarial document corpus. A production deployment should measure how many ordinary PDFs can be signed automatically without changing their visible semantics.

Interoperability evaluation should include independent implementations, DNSSEC classification (including Opt-Out and indeterminate replies), publisher HTTPS and CORS behavior, setup cost, review of supported bindings, and comparison with existing standards.

--- back

# ABNF and Canonical Encodings

The ABNF uses {{RFC5234}} and case-sensitive literals {{RFC7405}}. Its character rules are further constrained by the semantic requirements in this document. Octet counts are enforced separately.

~~~
versioned-record = %s"v=" nonzero *3DIGIT [ %s"; " 1*( %x20-7E ) ]
record = signed-part *( %s"; tst=" evidence-value )
signed-part = %s"v=1; a=ed25519-sha256; d=" domain
         %s"; s=" selector %s"; p=" hash64 %s"; t=" timestamp
         [ %s"; u=" uri64 ] %s"; bh=" hash64
         %s"; b=" sig64
evidence-value = 1*( %x21-3A / %x3C-7E )

domain = label 1*( %s"." label )
selector = label
label = alnum / ( alnum *61ldh alnum )
ldh = alnum / %x2D
alnum = lower / DIGIT
lower = %x61-7A
nonzero = %x31-39
timestamp = %x30 / ( nonzero *11DIGIT )

b64 = ALPHA / DIGIT / %x2B / %x2F
hash64 = 43b64 %x3D
sig64 = 86b64 2%x3D
uri64 = 1*( ALPHA / DIGIT / %x2D / %x5F )
key-record = %s"v=SDPP1; k=ed25519; p=" [ hash64 ]

record-line = 1*32768( %x20-7E )
detached-file = 1*32( record-line LF )
~~~

Every line must match `versioned-record`; only version 1 must additionally match `record`. Publishers encode each token in canonical padded Base64. A delimited evidence value that fails to decode or validate contributes no trusted time. Canonical Base64 MUST round-trip to the same encoded octets. The `uri64` value MUST decode to a permitted ASCII URI and MUST re-encode identically.

# Reference Positive Test Vector

The following is synthetic test material only. Never use the fixed seed in a real deployment. There is no live DNS authorization for `example.org`.

~~~
SEED (hex):
000102030405060708090a0b0c0d0e0f
101112131415161718191a1b1c1d1e1f
PUBLIC KEY (Base64):
A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
CONTENT (ASCII): "Hello, SDPP!" followed by LF
BINDING: detached
DOMAIN: example.org
SELECTOR: key1
SIGNING TIME: 1795284000
CONTENT HASH (Base64):
PTA4+bzbiQCv1HywSqgCK/3NM4PeM3JY5fagoCe1elU=
SHA-256 OF SIGNATURE INPUT (hex):
602a8730b673201386a11754699a58b2f28858122961665d086fa5da8c25e258
SIGNATURE (Base64; join lines):
2mUzQCUqhntB9FjYRbt4AETPxUaCcbiX4irSIt2be9Hw9Jd6
xpYcqqYMlWoHfSMEHTVLFi3D576P6/cMqg0fAw==
~~~

The complete record and negative cases are in the accompanying machine-readable vectors. `sdpp-timestamp-example-00.json` supplies a test-only TSA root, SHA-256 signature imprint, token and expected trusted time for this unchanged signature. With that root, the stamped and unstamped forms have the same domain result; only the stamped form establishes trusted time. Without independent trust configuration the embedded certificates alone establish no time. Required negative cases also cover small-order `A` and `R`, noncanonical points or scalars, invalid version envelopes, changed content or signed fields, ambiguous or revoked DNS keys, and DNSSEC failures.

# Acknowledgments

The design builds on the work of the DKIM community and the existing Internet cryptography and DNS standards communities.
