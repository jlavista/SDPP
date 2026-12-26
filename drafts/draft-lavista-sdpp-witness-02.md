---
title: "Simple Domain Provenance Protocol (SDPP): Key Record Witnesses"
abbrev: "SDPP Key Record Witnesses"
docname: draft-lavista-sdpp-witness-02
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-12-25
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
      Internet-Draft: draft-lavista-sdpp-04
  RFC2119:
  RFC8174:
  RFC5234:
informative:
  RFC3161:
  RFC7089:
  POLICY:
    title: "SDPP reference witness policy, 2026-12-25"
    target: https://sdpp.net/downloads/witness-policy-2026-12-25.json
  IA:
    title: "Wayback CDX server"
    target: https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server
  ARQUIVO:
    title: "Arquivo.pt APIs"
    target: https://arquivo.pt/api
  PERMA:
    title: "Perma.cc Developer Documentation"
    target: https://api.perma.cc/
--- abstract

A key record witness is an independent public service that retrieves a publisher's key record and makes a dated copy available. This document defines the witness requirement for SDPP publishers using unsigned DNS, constrained capture pointers, lookup profiles and a public-record result. A capture is neither current authorization nor proof of continuous publication.

--- middle

# Introduction

An SDPP file carries the public key. A reader can check its fingerprint against live DNS without requesting the key from the publisher's website. DNSSEC is recommended and needs no witness. Publishers with a proven unsigned delegation must confirm independent captures of their selector records under {{SDPPCORE}}. A verifier can ask archives how far back they observed the same record.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals, as shown here.

# Pointers

The key record URL is exactly `https://<d>/.well-known/sdpp/<s>.txt`, using the validated ASCII fields of {{SDPPCORE}}. Neither the public key file, a DNS service's Web page nor a redirected variant qualifies. A URL-indexed service can find captures without a pointer. A pointer service requires a locator.

The unsigned evidence field `wit` follows the complete signature. There are at most four per record, within the existing total of eight. Its value in ABNF {{RFC5234}} is:

~~~
wit-value  = witness-id ":" locator
witness-id = 1*16( %x61-7A / DIGIT / "-" )
locator    = 1*128( ALPHA / DIGIT / "-" / "_" / "." )
~~~

Apply the additional registered restrictions below. Malformed fields are Invalid. Preserve other syntactically valid identifiers but ignore unknown or disabled ones. Adding or removing a well-formed pointer does not change the signing input. For example, `; wit=perma:AB12-CD34` names a link, not a statement by the signer. A verifier MUST NOT use a document-supplied URL, host, or path. Build addresses only from trusted profiles. Index hints MUST NOT narrow a search, suppress a conflict or provide evidence without independent index and replay checks.

# Verification

1. Apply {{SDPPCORE}} first, including signature, digest, key, retirement and live revocation checks. For DNSSEC, do not consult witnesses by default; requested information cannot change that result. Do not use this extension for offline verification or indeterminate delegations. For a proven unsigned delegation require three independent matching DNS records, K. A disagreement, insufficient answers or a revoked selector cannot be repaired by a witness or publisher.
2. For each enabled index, request captures by the exact key record URL. Resolve enabled pointer profiles only according to the trusted registry. Bound index and response sizes, number of replays, time and concurrency. Prefer the newest entries. Do not count hints, calendar listings or hashes as observations. Never submit a save during verification.
3. A usable observation records the witness identifier, capture time in UTC and captured bytes. Require an exact original URL (including scheme, host and path), original and replay status 200, an unambiguous valid capture time not in the future, and an unmodified replay at that time. Reject redirects, replay substitutions and error pages. After stripping at most one final LF the body MUST parse as exactly one SDPP key record. Compare every byte to K, including any `na`; do not trim, fold or canonicalize. A pointer-only observation can add a match but MUST NOT cause a conflict.
4. Combine usable observations across witnesses. Process distinct capture times newest first. A mismatch or revocation at the newest time, including a tie with a match, gives **Unable to verify**. Report the conflict and time; it is not live revocation. Otherwise stop before the first time containing a mismatch. Do not bridge that boundary using an older matching copy. If none matched, there is no run.
5. The earliest matching time in the run is `firstSeen`. Count distinct witnesses with a match in that run. If at least `minWitnesses` qualify, return **Verified (DNS + public record)** and `onRecordSince` equal to `firstSeen`. If that time is later than the verification time minus `threshold` seconds, the verifier MUST also set `recent` and show a new-key warning with the result, including in machine-readable output. The warning does not change the result. If too few witnesses qualify, retain **Verified (DNS, 3 resolvers)** and, if known, show when the key was first seen. With separate prior consent only, an uncorroborated result MAY undergo direct publisher confirmation as specified by the core. An explicit confirmation that fails is not silently ignored.
6. A timeout, inaccessible service, missing capture, invalid response or rate limit supplies no observation; it is not a mismatch. Report which witnesses were consulted, their availability, usable dates and match flags, policy parameters and results. Display "on record since" as the oldest matching observation in the examined run, not the first publication date. Missing dates are unknown, not zero.

The reference policy {{POLICY}} uses one witness and a `threshold` of 2592000 seconds (30 days). These are local choices, not protocol constants. Verifiers supporting this procedure SHOULD run it by default for proven unsigned delegations after the DNS checks. Readers may disable lookups, select services or raise the minimum. A resolver-only result does not certify publisher compliance. Query all selected indexes, not just the first that agrees. Cache observations, not authorization, for at most one day; compare again with current DNS. Back off on throttling and obey service limits. Never substitute a different service for a disabled one.

# IANA Considerations

IANA is requested to create the "SDPP Witness Identifiers" registry, with Specification Required review. Each registration specifies an identifier, operator, discovery type, exact locator grammar and permanent profile reference. Reviewers should verify bounded retrieval, original URL and date binding, and privacy. Registration is not a trust decision. The initial entries are:

| ID | Operator | Discovery | Locator | Profile |
|---|---|---|---|---|
| ia | Internet Archive | URL | UTC14 | {{ia-profile}} |
| arquivo | Arquivo.pt | URL | UTC14 | {{arquivo-profile}} |
| perma | Perma.cc | Pointer | GUID | {{perma-profile}} |

UTC14 is fourteen decimal digits denoting a real Gregorian date and time `YYYYMMDDhhmmss` in UTC, year 0001 through 9999, seconds 00 through 59. GUID here means four uppercase ASCII letters or digits, a hyphen, then four more uppercase letters or digits.

## Internet Archive {#ia-profile}

Query `https://web.archive.org/cdx/search/cdx` {{IA}} with the encoded `url`, `output=json`, `fl=timestamp,original,statuscode,digest` and `filter=statuscode:200`. Parse the array after its header. Check `original`, `statuscode` and UTC14 `timestamp` before fetching `https://web.archive.org/web/<timestamp>id_/<url>`. The index groups different schemes and hosts. If browser cross-origin rules block replay, a date from the availability API and a calendar link are informational only.

## Arquivo.pt {#arquivo-profile}

Query `https://arquivo.pt/wayback/cdx` {{ARQUIVO}} with the encoded `url`, `output=json`, `filter==status:200` and `fields=timestamp,url,status,digest`. Each line is a JSON object. Check `url`, `status` and UTC14 `timestamp`, then fetch `https://arquivo.pt/noFrame/replay/<timestamp>id_/<url>`. Use identity coding where possible. In both profiles request a raw replay, not a rewritten page, and reject a visible conflicting Memento-Datetime {{RFC7089}}.

## Perma.cc {#perma-profile}

Construct `https://perma.cc/<GUID>` for an explicit human visit. This profile is **link only**. Public metadata {{PERMA}} does not establish the exact captured bytes; an authenticated archive download cannot be presumed available to readers. Do not fetch a link automatically, count it toward the minimum or treat it as a conflict.

# Publisher guidance

Serve the DNS line as `text/plain` at the exact key record URL with HTTP 200, at most one final LF, no redirect and no crawler exclusion. Request preservation through Save Page Now or Arquivo.pt ArchivePageNow. Before using a new key, an unsigned DNS publisher MUST confirm at least one independent matching observation by checking the original URL, date, status and replay bytes as in the verification procedure. A request, queued job, index listing or link-only Perma.cc citation is insufficient. A fresh match meets this publication requirement and lets readers report **Verified (DNS + public record)**, with the new-key warning until the match is `threshold` seconds old. To avoid the warning at first use, obtain the capture that far in advance.

Pointers are optional. Refresh captures periodically. Under the unsigned DNS profile, the publisher MUST request a new capture after each record change, including retirement and revocation. Never delay an emergency DNS revocation for archival. A DNSSEC publisher MAY use the same services for audit purposes.

# Security and privacy considerations

The archives are independent observers, not authorities. Archives may accept submissions from anyone, omit or remove captures, show different views, or report wrong dates. This specification makes no assumption that a crawler validated the publisher's TLS certificate at capture time. Gaps, bounded sampling, stale caches and delayed indexing can hide changes or cause false alarms. A compromised service can block an unsigned-domain result or invent apparent age, but cannot supply missing DNS authorization. A common authoritative DNS compromise can fool multiple resolvers. Prefer DNSSEC. A fresh capture shows only that a witness saw the record once. Anyone who briefly controls the domain's DNS and website can obtain one, so the new-key warning tells readers when to confirm an unexpected key with the publisher by other means. A capture is not an RFC 3161 timestamp {{RFC3161}}, proof of possession, proof of historical DNSSEC authorization or proof of who published a file.

Each lookup can reveal the client's address, time, domain and selector to a resolver or witness. Explain these disclosures before checking and offer an off switch. Use authenticated HTTPS, no credentials, cookies or referrer, no redirects, and respect configured proxies. Do not send document bytes, signature, digest or source URL. Use shared selectors, not per-reader identifiers. A pointer or unusual selector can be a tracking token. Do not automatically visit arbitrary links, fetch the publisher or relay requests through a verifier website.

--- back

# Example timeline

Suppose two archives saw the current record 60 and 40 days ago. One then saw a different record 20 days ago, and the other saw the current record again yesterday. Only yesterday's observation counts. Report that date as `firstSeen`, not a continuous 60-day interval. With a 30-day threshold the result is Verified (DNS + public record) with the new-key warning. If the newest observation had instead differed from DNS, the result would be Unable to verify.

# Changes since -01

A matching observation no longer needs a minimum age for **Verified (DNS + public record)**. A result whose earliest match is less than `threshold` seconds old carries a new-key warning instead.
