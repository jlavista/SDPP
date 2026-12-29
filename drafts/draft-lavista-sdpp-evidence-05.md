---
title: "Simple Domain Provenance Protocol (SDPP): Optional Time and Archived DNSSEC Evidence"
abbrev: "SDPP Evidence"
docname: draft-lavista-sdpp-evidence-05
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
  RFC3161:
  RFC5816:
  RFC5652:
  RFC5280:
  RFC4648:
  RFC1035:
  RFC1982:
  RFC4034:
  RFC6840:
  RFC9718:
  RFC9904:
  RFC9882:
informative:
  RFC4998:
  RFC9102:
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
--- abstract

This optional SDPP extension describes independent signature timestamps, renewal and historical DNSSEC corroboration. It defines the joint archival imprint and separate reporting for live and offline verification. Archived evidence does not substitute for a live authorization decision.

--- middle

# Requirements Language

{::boilerplate bcp14-tagged}

# Scope and Conformance

The record, signed input `I`, binding identifier, key lookup, retirement cutoff and live result are defined in {{SDPPCORE}}. This extension interprets the reserved `tst` and `dns` fields within that bounded unsigned tail. Basic timestamp support and archived DNSSEC support are separate optional profiles. An evidence producer MUST generate the applicable encodings and imprints below. A timestamp verifier MUST implement both direct imprints, renewal and reporting. An archive verifier MUST additionally validate the DNSSEC chain and meet the dual reporting requirements. No capability may be inferred from accepting the core evidence framing.

# Optional RFC 3161 Timestamps

The timestamp is independent evidence about the **signature** (and, when a `dns` field is present, optionally about an archived DNSSEC chain), not a second signature by the publisher. After computing `b`, a publisher or archive MAY request a timestamp from a time-stamping authority (TSA) of its choice under {{RFC3161}} as updated by {{RFC5816}}. Set `messageImprint.hashAlgorithm` to SHA-512 and `certReq` to TRUE. Two direct-token `hashedMessage` imprints are defined:

* **Bare signature imprint:** `SHA-512(Base64Decode(b))`. This dates the signature alone, subject to the uncertainty in {{tst-accuracy}}.
* **Joint archival imprint (when `dns` is present):** `SHA-512(ASCII("SDPP-DNSSEC1") || 0x00 || SHA-512(I) || SHA-512(Base64Decode(b)) || SHA-512(Base64Decode(dns)))`, where `I` is the exact signing input of {{SDPPCORE}} and `Base64Decode(dns)` is the decoded wire-format DNSSEC chain of {{archived-dnssec}}. This jointly binds the signature and the archived DNSSEC chain to `genTime` so the chain cannot be substituted after stamping.

Do not send the file, `bh`, the Base64 text of `b`, or `t` to the TSA. A requester SHOULD use a fresh nonce and MUST check the granted response against its request, including the nonce if present. Append the canonical padded Base64 of the binary CMS `TimeStampToken`, **not** the `TimeStampResp` wrapper, as `tst`. Request the certificates needed for offline validation; the recipient independently selects the trust anchor. A token matching either direct imprint above is a **direct** token; a token matching the joint archival imprint is also an **archival** direct token.

## Renewal

A timestamp is only as durable as the TSA's signature algorithm and certificates. To extend evidence, anyone holding the file MAY append a **renewal** token: a token whose `hashedMessage` is `SHA-512` of the exact decoded octets of the **immediately preceding** `tst` field. Renewal does not need the publisher's private key and does not change `b`. The core field limit permits at most three renewals of one direct token. Long-term archives needing more can keep evidence records {{RFC4998}} outside the file.

Following the chain-validation principle of {{RFC4998}} Section 5.3, timestamp renewal is intended to preserve validity across cryptographic transitions (for example, migrating from a classical TSA to a post-quantum TSA). Accordingly, only the outermost passing token in a renewal chain is evaluated under the verifier's **current** TSA signature and key-strength policy; each covered inner token is evaluated under the policy that was acceptable at the `genTime` of the earliest passing renewal that covers it. Verifiers without a reliable historical policy MAY apply current policy throughout, rejecting any chain that does not meet it. An inner token MUST NOT self-validate using its own `genTime`. Note that inline renewal relies on SHA-512 remaining second-preimage resistant; if SHA-512 itself weakens, inline renewal cannot rescue the record and external {{RFC4998}} evidence records must recommit the original protected data under a stronger hash.

## Timestamp accuracy and multi-TSA policy {#tst-accuracy}

An RFC 3161 `TSTInfo` MAY include an `accuracy` field ({{RFC3161}} Section 2.4.2) specifying `seconds`, `millis`, and `micros`. When present, the verifier computes the exact unrounded uncertainty `A` (never rounding down) and treats the token as establishing an existence interval `[T_low, T_high] = [genTime - A, genTime + A]`.

When `accuracy` is omitted, the token's clock uncertainty is **unknown**. A token with unknown accuracy MAY still be reported as general trusted signature time (explicitly marked as having unknown accuracy), but MUST NOT be used to satisfy time-bounded security checks (specifically, a key-record `na` retirement cutoff or an archived DNSSEC `RRSIG` validity window) unless the verifier's local policy explicitly configures a maximum uncertainty bound for that TSA.

When local policy requires corroboration from two or more independent TSAs for a deadline or validity window, every required TSA MUST independently satisfy the check; the conservative upper existence bound is the **later** of the individual upper bounds (`max(T1_high, T2_high)`).

## Verification of timestamps

Timestamp-capable verifiers MUST recognize **both** the bare signature imprint and (when `dns` is present) the joint archival imprint as valid direct **signature** time evidence, even when archival DNSSEC validation is disabled or unsupported. Only an archival direct token (or a valid renewal chain rooted at one) establishes the archive existence interval `[T_low, T_high]` for validating `dns`.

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

Within the core framing, noncanonical Base64, undecodable CMS, an incorrect imprint, or an untrusted TSA invalidates **only that token** (and renewals that depend on it). Continue evaluating other tokens and the core signature. Do not reject a token solely because its certificate set is not in DER sort order. Anyone can remove unsigned evidence. A trusted timestamp establishes that the signed statement existed **no later than** the attested time, not the exact signing or publication time, truth of the content, or domain ownership at that time. A token never rescues an invalid, unauthorized, or revoked signature.

## Trust policy and reporting

A verifier MUST use only explicitly configured anchors or anchors distributed as part of its identified local trust policy. A root supplied by a token, an unconfigured download, or a matching authority name alone confers no trust. A verifier MUST distinguish absent, unchecked, untrusted and trusted evidence. It MUST report the signing certificate subject and source of trust beside each trusted time, including renewals. State whether the source was built-in (with list version) or user-supplied; do not attribute user roots to a built-in list.

For each accepted proof, including intermediate renewals, machine-readable output MUST identify the one-based token position in wire order, time, direct or renewal status, authority, anchor certificate SHA-256 fingerprint (lowercase hexadecimal over DER), trust source (`built-in` or `user-supplied`) and version (null for an unversioned user set). Rejected tokens contribute no trusted time; report their status or warnings separately. A result without a validated chain MUST NOT identify any anchor as having established trust. The fingerprint identifies a policy decision; it is not a timestamp imprint.

The reference TSA policy is advisory. Implementations MAY replace or extend it. Suitable candidates have public audits, documented issuance and incident policies, a stable root, and RFC 3161 service with SHA-512 support. A distributed policy update SHOULD identify its version and the exact anchors it covers and be authenticated by an independently trusted signature before installation. Never update trust from a file being checked.

# Optional Archived DNSSEC Evidence {#archived-dnssec}

Archived DNSSEC evidence is OPTIONAL. A valid joint proof establishes that the document signature and an authenticated DNSSEC record authorizing its key existed together by `T_high`. It does not establish the exact signing time, publication, or continued service of that DNS record at the timestamp's `genTime`. This is cryptographic evidence against repudiation, not a determination of legal responsibility. It can survive a change in DNS provider or loss of a domain. It never replaces live verification when online or overrides a live `Revoked` result.

## Producing and preserving evidence

For a DNSSEC-authenticated key, a signer implementing this profile SHOULD collect the authenticated chain and obtain the joint timestamp by default. Provide a way to sign offline. If collection or timestamping fails, retain the valid signature and clearly report the absence of lasting proof. A bare timestamp is not a substitute for that proof.

A recipient or archive MAY preserve evidence without a signing key. Verify the protected bytes and selected signature first. Require a live **Verified (DNSSEC)** result; do not use the new token to establish initial eligibility for a retired key. Require separate consent for preservation requests. A recipient's timestamp dates preservation, not signing. These procedures also apply to files never published online.

Before attaching either field, the producer MUST validate the complete chain locally against pinned roots, match the algorithm and fingerprint, and verify the joint token and full uncertainty interval under the rules below. A resolver's authenticated-data bit alone is insufficient. Append `dns` and the joint `tst` together without replacing existing evidence or changing the signing input. For a detached signature update its sidecar; for an embedded signature reconstruct a copy under the same binding. Respect the binding limits and the core limits of one `dns`, four `tst` and eight evidence fields per record. If preservation fails, leave the original unchanged.

Disclose the requests before sending them. The resolver sees the selector and domain. The TSA and any relay see a hash imprint, request time, connecting address and any nonce. They need neither the file nor its location. A relying party must retain a copy including the evidence: removing the unsigned tail can remove the proof without invalidating the signature.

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

Because the TSA becomes a trust anchor for historical domain-key authorization time (beyond signature age alone), verifiers MAY configure separate archival TSA trust anchors. A producer MAY request two independent direct timestamps over the same joint imprint. A policy requiring two authorities MUST validate both, use the interval from `min(T1_low, T2_low)` to `max(T1_high, T2_high)` and reject a duplicate authority or a renewal offered as independent corroboration.

## Root trust anchors

Retain dated DNS root and TSA trust material across rollovers for historical checks. Expired or superseded anchors are not thereby trusted for current lookups. Preserve the original joint token when renewing and report the earliest applicable certificate expiry for the next renewal. Renew before that expiry, not after it.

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

* **No silent fallback when online:** An online verifier MUST apply the consent and live discovery rules as specified in {{SDPPCORE}}. Network failure, resolver timeout, SERVFAIL, DNSSEC bogus, indeterminate status, missing key record, or key mismatch MUST keep the live outcome as **Unable to verify** and MUST NOT silently promote the verdict to any live Verified result using `dns`.
* **Live revocation always wins:** If live discovery establishes **Revoked**, the live outcome for that record MUST remain **Revoked**, even when valid archived DNSSEC evidence is present. Do not infer that the proof predates revocation.
* **Separate labeling:** Machine-readable results and user interfaces MUST report live verification and archived DNSSEC evidence separately. Label verified evidence distinctly (for example, **Archived DNSSEC evidence verified**, alongside the upper existence bound `T_high`, TSA identity, and whether live revocation was checked). Do not display the archived check as live verification.
* **Explicit offline archive-only mode:** A verifier MAY offer an explicit opt-in offline archive-only mode for air-gapped or historical inspection. In that mode, the verifier performs **zero** DNS or publisher HTTPS lookups, verifies the core signature, RFC 3161 timestamps, and `dns` chain locally, and MUST display a clear warning that live revocation was not checked.

With the protected file, its signature record, the jointly timestamped DNSSEC evidence and the necessary trust material, historical verification does not require a reachable website. The offline verifier MUST NOT contact a witness or publisher. For unsigned DNS the signature can still be checked against its enclosed key offline, but a witnessed HTTPS copy does not provide an authenticated DNSSEC chain. A `wit` pointer names a capture; it cannot establish historical authorization, satisfy `na` or replace `dns` and `tst`.

# Security Considerations

Do not let an untrusted time alter a key retirement decision. In particular, ignoring invalid evidence is not permission to ignore the key record's cutoff. A verifier that cannot establish the required time applies the failure rule in {{SDPPCORE}}.

## Archived DNSSEC security considerations

Archived DNSSEC evidence ({{archived-dnssec}}) introduces additional threat-model properties that verifiers and relying parties MUST understand:

* **Post-revocation replay window:** A DNSSEC `RRSIG` over a key record typically remains valid for days or weeks. If a publisher's SDPP private key is compromised and promptly revoked in live DNS (`ph=`), an attacker holding the compromised key and a previously cached pre-revocation `TXT` + `RRSIG` chain can still sign new forged documents and obtain valid joint RFC 3161 timestamps until that `RRSIG`'s expiration time. Online verifiers MUST therefore always perform live lookup (where live `Revoked` overrides archived evidence), offline archive-only verifiers MUST prominently warn that live revocation was not checked, and publishers generating archival snapshots SHOULD use shorter `RRSIG` validity periods where operational constraints allow.
* **Private signing key compromise:** The proof does not identify the person who used the signing key. A stolen key can produce a valid signature without the owner's approval.
* **DNS administration:** A DNS operator or registrar can act independently or be compromised. DNSSEC authenticates the zone's data, not the owner's intent.
* **Domain transfer:** The current owner of `d` may differ from the party controlling it when the evidence was collected.
* **Elevated TSA trust:** For bare timestamps, a compromised TSA can only backdate the existence time of an already-authorized signature. For archived DNSSEC evidence, a compromised or colluding TSA could stamp an old, expired DNSSEC chain alongside a newly forged signature (using a compromised old signing key) to fabricate historical authorization. Relying parties with high archival assurance needs SHOULD configure dedicated archival TSA trust anchors or require corroboration from two or more independent TSAs.
* **Algorithmic complexity (KeyTrap):** Malicious `dns` payloads can pack colliding key tags and bogus signatures to trigger quadratic verification work. Verifiers MUST enforce the decoded byte limit (16384 octets), RR count limit (64), uncompressed-name rule, zone-cut/CNAME caps (8 each), and hard cryptographic verification caps (32 per record, 128 per file).
* **Post-quantum archival exposure:** Classical DNSSEC signatures (RSA, ECDSA, Ed25519) and classical RFC 3161 tokens inside archived evidence are vulnerable to future cryptographically relevant quantum computers ("harvest now, forge later" applied to archived authorization chains). Archival records MUST be renewed with a post-quantum TSA before classical DNSSEC and TSA algorithms are broken; verifiers MUST NOT label archived classical DNSSEC chains as post-quantum verified as a whole.

# IANA Considerations

No new allocation is requested. The evidence names are reserved in {{SDPPCORE}}.

--- back

# Changes since -04

Updates the core reference to -06. The publisher JSON change does not change the evidence formats or timestamp inputs.

# Changes since -03

Updates the normative reference to the core specification to revision -05. The evidence formats and signing inputs are unchanged.

# Test Vectors

`sdpp-dnssec-evidence-00.json` supplies an offline DNSSEC capture fixture for testing joint evidence. Check the exact wire bytes, reject bare timestamps for archival use and enforce the complete uncertainty interval.

`sdpp-timestamp-example-00.json` exercises direct timestamps and renewal; `sdpp-timestamp-trust-00.json` covers authority and trust-source reporting {{SDPPVECTORS}}. Compare the same token with an empty trust store and with its independently configured root: only the second establishes a trusted time. A test root is never a production trust anchor.
