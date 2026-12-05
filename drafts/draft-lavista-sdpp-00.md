---
title: "Simple Domain Provenance Protocol (SDPP): Domain-Based Content Authentication"
abbrev: "SDPP Core"
docname: draft-lavista-sdpp-00
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-12-03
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
  RFC7929:
  RFC8018:
  RFC8767:
  RFC8792:
  RFC8932:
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
--- abstract

Simple Domain Provenance Protocol (SDPP) associates exact file bytes with a signing domain using post-quantum signatures. Each signature record carries an ML-DSA public key and names its algorithm. The signing domain publishes a short selector-specific DNS TXT record containing the algorithm and a SHA-512 fingerprint of that key. A DNSSEC-authenticated answer needs no publisher HTTPS lookup. For a confirmed unsigned delegation, the same line must also be served from a fixed HTTPS location on the signing domain. An unknown or failed DNSSEC validation is not an unsigned delegation. Browser verifiers query a configured validating resolver using authenticated DNS-over-HTTPS (DoH) and check the file locally. Optional RFC 3161 tokens in the same record can independently establish when the signature already existed and can be renewed; they do not authorize the key. SDPP does not establish truthfulness, original authorship, AI generation, or editing history. This document defines the core protocol, the signature algorithm registry, and the detached binding.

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

**Signature record**: a canonical signed statement containing the algorithm, domain, selector, public key, claimed time and content hash, followed by its signature and optional independently verifiable timestamp evidence.

**Key record**: the line `v=SDPP1; a=...; ph=...` published in DNS, and for unsigned delegations also over HTTPS, that names the algorithm and commits to the authorized public key.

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

The signature is computed with the pure ML-DSA signing algorithm (ML-DSA.Sign, Algorithm 2 of {{FIPS204}}) over the SDPP signing input with an **empty context string**. HashML-DSA (pre-hash ML-DSA) MUST NOT be used. Signers SHOULD use the default hedged (randomized) variant; the deterministic variant is permitted and is used for reproducible test vectors. Verifiers use ML-DSA.Verify (Algorithm 3) with an empty context string. Domain separation is provided by the signing input (see {{signing-input}}) rather than the context string, because some widely deployed implementations do not support context strings.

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

The order, tag spelling, punctuation, spaces, and encodings are fixed by version 1. Fields are separated by `; ` (semicolon followed by one ASCII SP); no other whitespace, line folding, or trailing semicolon is allowed. An optional `u` appears between `t` and `bh`. After the complete `b` value a signer or archive MAY append up to four `; tst=BASE64_TOKEN` fields on the **same line**. Unknown, duplicate or out-of-order fields are invalid, except that `tst` MAY repeat after `b`.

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
| `tst` | RFC 3161 TimeStampToken over the decoded signature or over the preceding token; not signed by the publisher | Optional; at most four, after `b` only |

`a` MUST match the `alg-name` syntax in {{abnf}}. For a registered algorithm the verifier knows, `p` MUST decode to exactly the public key length and `b` to exactly the signature length of that algorithm; otherwise the record is Invalid.

`d` MUST be a lowercase DNS hostname with at least two labels; each label follows conventional ASCII hostname syntax, and internationalized domains use valid IDNA2008 A-labels {{RFC5890}} {{RFC5891}}. IP literals, trailing dots, non-ASCII Unicode labels, and invalid A-labels are rejected; in particular, the last label MUST NOT consist only of digits, or of `0x` followed only by hexadecimal digits, because URL parsers read such names as IPv4 addresses. `s` MUST be a single lowercase DNS hostname label. The complete DNS owner name (including `s`, `_sdpp`, and `d`) MUST fit DNS wire-format limits {{RFC1035}}. A selector MUST NOT identify different key material over time.

`t` MUST be an unpadded decimal representation of an integer in the range 0 through 253402300799 (no leading zeros except `0`). It is a **publisher assertion**, not an independently trusted timestamp. Future-dated records MAY be flagged separately from cryptographic validity.

If `u` is present, its value is the canonical unpadded Base64url encoding {{RFC4648}} of an absolute ASCII HTTP or HTTPS URI {{RFC3986}} of at most 2048 octets. The decoded URI MUST have a nonempty host and no userinfo; it MAY have a path, query, or fragment. The signer SHOULD omit credentials, tracking tokens, and private query parameters. The verifier MUST NOT normalize or automatically retrieve this URI. Its host does not confer signing identity and need not equal `d`.

`p` is covered by the signature. It is not evidence that the domain authorized the key. `bh` MUST decode to exactly 64 octets. The complete normative syntax appears in {{abnf}}.

## Size limits

ML-DSA records are several kilobytes long: about 7.1 KB for `mldsa65` and 9.8 KB for `mldsa87` before timestamps. The following limits apply to every binding:

| Item | Limit |
|---|---|
| Signed part (from `v=` through the end of the `b` value) | 65536 octets |
| Record line, including every `tst` field, excluding binding framing | 131072 octets |
| `tst` fields per record | 4 |
| Records per file | 16 |
| SDPP data per file (all records, timestamps and binding framing) | 1048576 octets |
| Decoded `u` value | 2048 octets |

A record or file exceeding a limit is malformed. The signed-part limit leaves room for future algorithms with larger signatures; the line limit accommodates four post-quantum timestamp tokens.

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

`||` means exact octet concatenation. `I` is signed directly; there is no separate pre-hash. All fields from `v` through `bh` and the literal `; b=` are signed, including `a` and the public key `p`. Neither the Base64 signature value nor anything after it (including the delimiter before `tst`) is part of `R`. Appending or removing a timestamp does not require the private key and does not change `b`. The binding identifier prevents a record signed for one byte-extraction rule from being reused under another. Implementations MUST NOT perform newline normalization, Unicode normalization, perceptual processing, image re-encoding, PDF rendering, or automatic correction of protected bytes.

A verifier computes `I` from the received record and checks `ML-DSA.Verify(p, I, b, ctx = "")` for the algorithm named by `a`. ML-DSA verification rejects malformed signature encodings; no additional strictness checks are needed.

The binding MUST ensure that excluding signature storage cannot allow unsigned data to change the content that the recipient interprets. This is a safety property of each binding, not a new core feature.

# Optional RFC 3161 Timestamps

The timestamp is independent evidence about the **signature**, not a second signature by the publisher. After computing `b`, a publisher MAY request a timestamp from a time-stamping authority (TSA) of its choice under {{RFC3161}} as updated by {{RFC5816}}. Set `messageImprint.hashAlgorithm` to SHA-512 and `hashedMessage` to `SHA-512(Base64Decode(b))`, and set `certReq` to TRUE. Do not send the file, `bh`, the Base64 text of `b`, or `t`. A requester SHOULD use a fresh nonce and MUST check the granted response against its request, including the nonce if present. Append the canonical padded Base64 of the binary CMS `TimeStampToken`, **not** the `TimeStampResp` wrapper, as `tst`. Request the certificates needed for offline validation; the recipient independently selects the trust anchor. A token over the signature is a **direct** token.

## Renewal

A timestamp is only as durable as the TSA's signature algorithm and certificates. To extend evidence, anyone holding the file MAY append a **renewal** token: a token whose `hashedMessage` is `SHA-512` of the exact decoded octets of the **immediately preceding** `tst` field. Renewal does not need the publisher's private key and does not change `b`. A record carries at most four `tst` fields in total, so a direct token can be renewed up to three times. Long-term archives needing more can keep evidence records {{RFC4998}} outside the file.

## Verification of timestamps

Verification of trusted time is OPTIONAL; recognizing the bounded evidence syntax without changing the publisher signing input is REQUIRED. After validating the content digest and the signature, a timestamp-capable verifier evaluates each token in order:

1. Decode canonical Base64 and parse the CMS SignedData {{RFC5652}} containing `TSTInfo`. Require a SHA-512 message imprint. The token is direct if the imprint equals `SHA-512(Base64Decode(b))`. The token is a renewal if it is not the first `tst` and the imprint equals SHA-512 of the decoded octets of the immediately preceding `tst`. Otherwise the token fails.
2. Verify the CMS signature, signed content type and message digest, and the signing-certificate identifier (`SigningCertificate` or `SigningCertificateV2`) under {{RFC3161}} and {{RFC5816}}.
3. Validate a certification path {{RFC5280}} at `genTime` to a TSA anchor configured **independently** of the record. Certificates carried in the token do not confer trust. Require the TSA signer certificate's critical extended key usage to contain only `id-kp-timeStamping`; require the certificates in the path to be valid at `genTime`. Use an acceptable signature and key-strength policy; MD5 or SHA-1 signatures and RSA keys under 2048 bits MUST NOT be accepted. A SHA-1 ESS certificate identifier is not a SHA-1 signature. Trust-anchor self-signatures are not part of path validation. Verifiers that support TSAs signing with ML-DSA follow {{RFC9882}}; a verifier that does not support the token's signature algorithm treats the token as establishing no trusted time.
4. A direct token passes if steps 1 to 3 succeed. A renewal passes if steps 1 to 3 succeed, the token it covers passes, and its `genTime` is not earlier than the `genTime` of the token it covers. A renewal with an earlier `genTime` is ignored with a warning; it does not make the record Invalid.

The verifier reports, separately from the publisher's `t` and the domain outcome:

* the **original time**: the earliest `genTime` among passing direct tokens, identifying the TSA;
* the **renewed time**, if any: the latest `genTime` among passing renewals, identifying the TSA; and
* optionally an advisory **renew-before** time: the earliest `notAfter` among the certificates in the validated path of the latest passing token.

For this report, discard any fraction of the `genTime` second; any passing TSA in the same second may be named. Check certificate validity at the token time before reducing reporting precision. Certificate expiry after `genTime` does not by itself invalidate the token. Tokens without an `accuracy` field have unknown accuracy. No trust anchor or an unsupported token establishes no trusted time. Verifiers MUST NOT automatically fetch certificates, revocation data, or any URL from evidence. Local policy MAY use offline revocation information.

A `tst` field must be structurally delimited and have a nonempty value without spaces or semicolons. Within that framing, noncanonical Base64, undecodable CMS, an incorrect imprint, or an untrusted TSA invalidates **only that token** (and renewals that depend on it). Continue evaluating other tokens and the core signature. Do not reject a token solely because its certificate set is not in DER sort order. Anyone can remove this evidence. A trusted timestamp establishes that the signed statement existed **no later than** the attested time, not the exact signing or publication time, truth of the content, or domain ownership at that time. A token never rescues an invalid, unauthorized, or revoked signature.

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

The key record contains exactly three ordered tags, `v`, `a` and `ph`, separated by `; ` (semicolon and ASCII SP), and is about 112 octets long, so it fits in one DNS character-string. `ph` is the canonical padded Base64 of 64 octets; the empty value `ph=` marks the selector as revoked. Multiple DNS character-strings in **one** TXT resource record are concatenated in order without adding separators. Different TXT resource records MUST NOT be concatenated. A candidate is a TXT resource record whose concatenated value begins with `v=SDPP1` followed by `;` or the end of the value; exactly one candidate MUST exist for a selector, and it MUST match `key-record` in {{abnf}}. Missing, malformed, or ambiguous records MUST NOT authenticate content; unrelated TXT records MAY be ignored. CNAME aliases MAY be followed subject to bounded processing, with `d` remaining the signing identity and not becoming the CNAME target.

A key record **matches** a signature record when its `a` equals the record's `a` and its decoded `ph` equals SHA-512 of the decoded `p`. Publishing a fingerprint rather than the key keeps the DNS answer small enough for UDP without truncation; the signature record supplies the key, and the signature covers it.

A publisher generates a dedicated signing key, publishes its key record, and signs approved content. If the TXT RRset is not DNSSEC-authenticated because the delegation is unsigned, the publisher MUST also serve the same line over HTTPS as defined below. Neither path requires signing with a TLS private key.

The SDPP key MUST be generated independently of TLS and DKIM keys. Signing implementations SHOULD protect the private SDPP key separately from credentials that permit editing public website content. In particular, the mere ability to upload or change a publicly served file MUST NOT be sufficient to authorize creation of a SDPP signature or replacement of the DNS-authorized signing key. This last separation depends on actual deployment privileges and is not guaranteed merely by selecting DNS discovery.

Selectors SHOULD identify keys rather than documents, recipients, or users. No document, unrelated website, or HTTPS endpoint can substitute for the required DNS TXT record.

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
| Explicit DNSSEC-bogus result or known validation failure | Unable to verify; no insecure fallback |
| Resolver timeout, SERVFAIL, connectivity failure, or unresolved DNS error | Unable to verify; no success inference |
| No key record, malformed key record, or multiple SDPP candidates | Unable to verify; not evidence of revocation |
| DNSSEC status not established | Unable to verify |

HTTPS confirmation is a positive requirement on the unsigned path, not recovery from a DNS failure. The `a` value of a revoked key record is not compared with the signature record.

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
5. Optionally checks inline timestamps. Independently resolves the mandatory key record, distinguishes revocation from a missing key, and applies the DNSSEC or DNS + HTTPS path above. No required source can be ignored to obtain a match. Lookups are deduplicated by owner name, so a file (at most 16 records) causes at most 16 key-record lookups.
6. Reports each signature independently, including the signing domain, the algorithm, the authorization path, the publisher-claimed time, the domain result and, separately, any trusted original and renewed times and their TSAs. Distinguish no token, a token not checked, and a checked token that established no trusted time.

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

**Rotation** is not revocation. Provision the new key under a new selector before switching signers. Retain the key record and, for unsigned DNS, the matching HTTPS line for the old, uncompromised selector while earlier documents should verify. Retired private keys SHOULD be securely destroyed. A missing key record is **Unable to verify**, not proof of revocation. Moving to another algorithm is a rotation to a new selector.

**Revocation** is an explicit, one-way withdrawal: replace the selector's key record with the same line and an empty `ph=` (for example `v=SDPP1; a=mldsa87; ph=`), in DNS and, for an unsigned delegation, at the HTTPS location. Once observed through secure DNS, or through both DNS and HTTPS for a confirmed unsigned delegation, this yields **Revoked** for every signature under that selector. A past `t` or even an earlier trusted timestamp cannot override it. No time-based revocation cutoff is defined. Never reuse or reactivate a revoked selector. Bogus or indeterminate DNS does not establish revocation. On an unsigned delegation, a revocation seen in only one channel is reported as **Unable to verify** (revocation not confirmed), because unauthenticated DNS alone must not be able to change a result to Revoked.

A publisher or someone who obtains the private key can backdate `t`. Current (or cached) domain authorization does not prove historical authorization, even when a TSA independently establishes that the signature already existed. DNS caching and stale data can delay observation of revocation {{RFC8767}}. Cached or offline key verification MUST NOT be described as a fresh domain-key lookup.

# Deployment and Privacy

Publishers SHOULD sign each unchanged resource version once, preferably after the last content-changing processing stage, rather than once per request. Different resource variants with different protected bytes require separate signatures. For HTTP distribution {{RFC9110}}, SDPP protects the complete file after undoing applicable transport content codings, not HTTP headers, individual range fragments, or framing. A verifier processing range responses needs the complete reconstructed artifact. Signature insertion may require updating `Content-Length` and strong ETags. The `t` value is a signing-time assertion, not a delivery or download receipt.

The signing integration SHOULD make eligible publication scopes easy to configure. It MUST NOT indiscriminately authenticate user uploads, reflected responses, or unreviewed third-party documents as official publisher content. Restricting signing authority is an **operational** requirement; the DNS record alone cannot prevent misuse when an attacker obtains signing-key access or compromises the authorized signing pipeline.

Tools that store private keys SHOULD use the PKCS#8 {{RFC5958}} seed form defined for ML-DSA in {{RFC9881}}, encrypted with a passphrase (for example PBES2 with PBKDF2 and AES-256-CBC {{RFC8018}}), so that keys can move between implementations. The seed form is 32 octets; the expanded private key can be derived from it.

The verifier MUST process content locally. Neither resolver nor publisher receives the file, digest, or signature. DNS reveals the domain and selector to the resolver. On the unsigned path, the publisher can also observe the selector, client network address, and verification time. Discovery MUST follow a user action or prior explicit opt-in that covers these contacts. Never automatically fetch `u` or allow a document to select a resolver. A TSA sees a hash of the signature (or of an earlier token) and the request time; it never sees the file.

Publishers SHOULD share selectors across documents, not identify users or documents in selectors. Verifiers SHOULD deduplicate lookups and bound cache lifetimes by DNS TTL, HTTPS freshness and local policy. They MUST bound lookup count, aliases, bytes and time and avoid contacting private-network services on behalf of untrusted records. Both the DoH service and any cross-origin publisher confirmation must permit browser access.

Useful nonnormative deployment targets include one-time activation, one TXT record per signing key, zero document-by-document publisher actions, zero extra files for embedded bindings, no document-upload requirement, and one or fewer explicit verification actions after file selection. Such claims require measurement rather than presumption.

# Security Considerations

## Unsigned DNS and the trusted resolver

DoH protects the channel to a trusted resolver, not the origin of unsigned DNS data. On the unsigned path, substitution of a DNS record alone is insufficient: the signing domain must serve the same line over certificate-validated HTTPS. The two sources may share administrative control; this is not a guarantee of independent operators or protection from compromise of both channels, a trusted validator, the Web PKI, or the SDPP signing key.

The channels are also not fully independent because Web PKI domain validation itself relies on DNS. An attacker able to control the unsigned DNS answers seen by a certification authority could obtain a certificate for the signing domain and then serve a forged HTTPS line. Multi-perspective issuance corroboration {{CABFBR}} makes such attacks harder but does not remove them. DNSSEC removes this dependency.

DNSSEC authenticates DNS records under its chain of trust but does not protect against compromise of the domain's authoritative DNS administration, registrar, DNSSEC signing keys, or SDPP signing private key. DNSSEC validation failures MUST result in inability to verify, not insecure retry. For high-stakes publication, DNSSEC deployment and a verifier policy requiring DNSSEC are RECOMMENDED, but are not baseline adoption requirements.

## Post-quantum considerations {#pq-security}

ML-DSA is designed to resist attacks by quantum computers, and SHA-512 is used for every hash. An attacker who records signed files today and later obtains a cryptographically relevant quantum computer cannot use it to forge a valid SDPP signature for a key it does not hold.

The rest of the chain is weaker today. DNSSEC, the Web PKI and the TSAs commonly used for RFC 3161 tokens rely on classical algorithms such as RSA and ECDSA. An attacker with such a computer could forge DNSSEC answers, TLS certificates, or classical timestamp tokens at the time of verification, and so make a key of its choosing appear authorized or a signature appear older ("harvest now, forge later" applied to authorization and time evidence rather than to the signature). SDPP limits this exposure in three ways: the signature algorithm is post-quantum from the start; the key record commits to the exact key with SHA-512, so post-quantum DNSSEC or Web PKI can later be adopted without changing SDPP; and timestamp renewal allows evidence to move to a post-quantum TSA. Verifiers therefore report the signature algorithm, the authorization path, and the time evidence (authority and validity) separately, and do not label a result as post-quantum as a whole.

ML-DSA signing uses fresh randomness by default (hedged signing), which reduces exposure to fault and side-channel attacks on the signer. The deterministic variant is suitable for test vectors. ML-DSA signatures are strongly unforgeable; no additional checks of key or signature encodings are needed beyond the length checks above and ML-DSA verification itself.

## Authority separation and compromised hosting

Publishing ordinary website content is different from authorizing a SDPP signing key. DNS publication can keep that authorization separate from web content hosting when the DNS administrators, private signing keys, and web-publishing infrastructure are independently secured. This separation is **not automatic**: a publisher that stores its SDPP private key on a compromised web server, or signs all user uploads, can still produce authenticated malicious content. Implementations SHOULD protect signing keys and apply restrictive publisher authorization scopes. Do not interpret SDPP as proving an editorial approval process.

A forged document signed using an unrelated, deceptive, or lookalike domain can verify successfully for that **actual** domain. Clients MUST show or make clearly accessible the exact signing domain and MUST NOT imply equivalence to a brand, parent domain, or apparent source URL without an independent policy.

## Revocation and historical limitations

An empty `ph=` record withdraws authorization, but DNS caches and stale answers {{RFC8767}} can delay its observation. On an unsigned delegation, revocation requires both channels, so interference with one channel can delay a Revoked result but cannot produce a positive result. The publisher's `t` can be backdated. Optional TSA evidence gives an upper bound on when a signature existed; it does not provide archival domain-key history, survive revocation as a domain authorization, or prove original creation.

## Hostile files and resource limits

Malicious files can exploit ambiguous parsers, unsigned interpretation-changing bytes, memory exhaustion, or network request amplification. Post-quantum records are larger than classical ones, so verifiers MUST enforce the size limits in this document before decoding or verifying. File bindings MUST define exactly which bytes are protected and MUST fail closed where excluded signature storage could alter rendered meaning. The core does not make files safe to render. PDF-specific parser, revision, and visual interpretation risks are addressed in a separate experimental PDF binding {{SDPPPDF}}. Verification cannot protect against a legitimate signer acting maliciously.

# Conformance and Extensibility

A **SDPP core signer** MUST implement the record format including signed `a` and `p`, at least one registered algorithm, applicable key publication rules, signing input, and at least one binding. A **SDPP core verifier** MUST implement version dispatch, both `mldsa65` and `mldsa87`, bounded parsing of inline evidence and the size limits, mandatory DNS TXT, both authorization paths, revocation, failure semantics, and the detached binding. Obtaining and validating trusted timestamps are optional. A **browser-hosted network verifier** MUST use authenticated DoH to a configured trusted validating resolver. A native verifier MAY use another adequately trusted validating interface. A **format-specific verifier** also implements the named file binding.

New signature algorithms are added through the registry in {{iana}}. An algorithm specification MUST define the `a` value, public key and signature encodings and lengths, and the signing and verification operations over the signing input `I`; it MUST NOT change the record syntax, key record, or binding rules. Future file bindings MUST define an unambiguous `F`, the precise protected bytes, record extraction/framing, maximum resources, and safeguards against unsigned interpretation-changing data. They MUST NOT add alternate identity mechanisms or DNS discovery methods as implicit dependencies. Incompatible core behavior requires a future version.

# IANA Considerations {#iana}

IANA is requested to register `_sdpp` for `TXT` in the **Underscored and Globally Scoped DNS Node Names** registry {{RFC8552}}, and `sdpp` in the **Well-Known URIs** registry {{RFC8615}} (URI suffix: `sdpp`; change controller: IETF; reference: this document; related information: selector-specific key record confirmation and public key files). No new RR type or media type is requested.

IANA is requested to create a new registry, **SDPP Signature Algorithms**, with the registration policy Specification Required {{RFC8126}}. Each entry has the fields: Name (the `a` value, matching `alg-name`), Description, Public key length, Signature length, and Reference. The designated expert checks that the specification meets the requirements in the section on conformance and extensibility. The initial contents are:

| Name | Description | Public key | Signature | Reference |
|---|---|---|---|---|
| `mldsa65` | ML-DSA-65, pure, empty context {{FIPS204}} | 1952 | 3309 | this document |
| `mldsa87` | ML-DSA-87, pure, empty context {{FIPS204}} | 2592 | 4627 | this document |

# Relationship to Other Standards

SDPP inherits domain identity, selector-based DNS key discovery, and DKIM-style fields from {{RFC6376}}. A browser uses DoH {{RFC8484}} to retrieve the TXT record. Unlike DKIM, SDPP publishes a fingerprint rather than a key in DNS, signs the enclosed public key and binding identifier along with the exact protected-file digest, and requires publisher HTTPS confirmation for an unsigned delegation. SDPP does not sign email headers or use email canonicalization.

HTTP Message Signatures {{RFC9421}} and HTTP Digest Fields {{RFC9530}} can authenticate messages and representations. Signed HTTP Exchanges {{SignedExchanges}} can make HTTP responses portable. SDPP targets a signature carried with a standalone file without reconstructing the original HTTP exchange. Whether a profile of those standards could meet the same deployment targets with less total complexity merits review.

C2PA {{C2PA}} provides signed content credentials with broader optional provenance capabilities. SDPP deliberately limits its problem to domain authorization and exact-byte integrity. SDPP does not assert that C2PA requires a server for every use, that C2PA detects AI authorship, or that SDPP provides stronger factual assurance. ISO PDF digital signatures and their trust models must be compared in the PDF binding, not replicated in the core. DNS-based key discovery is also used elsewhere, e.g. {{RFC7929}}. New DKIM work, including post-quantum algorithms for DKIM, should be tracked for possible reuse without a dependency on unfinished proposals.

# Implementation Status

This section records the status of known implementations at the time of writing and will be removed before publication.

Open-source implementations of signing and verification exist in Go, Python, Rust, C#, Java and TypeScript (Node.js and browsers), together with a command-line tool, a desktop application, a GitHub Action and a browser verifier at https://sdpp.net. They use the ML-DSA implementations of the Go standard library, the Python `cryptography` package, the RustCrypto `ml-dsa` crate, .NET 10, the JDK 25 `ML-DSA` provider and `@noble/post-quantum`. Machine-readable positive and negative test vectors accompany this specification {{SDPPVECTORS}}; all implementations pass them and verify each other's signatures. Independent implementations, comprehensive DNS interoperability testing, and external security review are needed before production-scale deployment. The detached binding provides a minimal interoperability baseline.

PDF embedding is addressed in a companion experimental document. It is not required for core conformance, and its compatibility and security properties require evaluation against multiple PDF parsers and an adversarial document corpus. A production deployment should measure how many ordinary PDFs can be signed automatically without changing their visible semantics.

Interoperability evaluation should include independent implementations, DNSSEC classification (including Opt-Out and indeterminate replies), publisher HTTPS, redirect and CORS behavior, setup cost, review of supported bindings, and comparison with existing standards.

--- back

# ABNF and Canonical Encodings {#abnf}

The ABNF uses {{RFC5234}} and case-sensitive literals {{RFC7405}}. Its character rules are further constrained by the semantic requirements in this document. Octet counts are enforced separately.

~~~
versioned-record = %s"v=" nonzero *3DIGIT [ %s"; " 1*( %x20-7E ) ]
record = signed-part *4( %s"; tst=" evidence-value )
signed-part = %s"v=1; a=" alg-name %s"; d=" domain
         %s"; s=" selector %s"; p=" b64text %s"; t=" timestamp
         [ %s"; u=" uri64 ] %s"; bh=" hash512
         %s"; b=" b64text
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

key-record = %s"v=SDPP1; a=" alg-name %s"; ph=" [ hash512 ]
https-key-file = key-record [ [ CR ] LF ]
pub-file = b64text [ LF ]

record-line = 1*131072( %x20-7E )
detached-file = 1*16( record-line LF )
~~~

Every line must match `versioned-record`; only version 1 must additionally match `record`. In `https-key-file`, a CR is permitted only when followed by LF. Publishers encode each token in canonical padded Base64. A delimited evidence value that fails to decode or validate contributes no trusted time. Canonical Base64 MUST round-trip to the same encoded octets. The `uri64` value MUST decode to a permitted ASCII URI and MUST re-encode identically.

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
