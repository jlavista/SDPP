---
title: "Simple Domain Provenance Protocol (SDPP): Key Record Witnesses"
abbrev: "SDPP Key Record Witnesses"
docname: draft-lavista-sdpp-witness-04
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
      Internet-Draft: draft-lavista-sdpp-05
  RFC2119:
  RFC8174:
  RFC5234:
  WARC:
    title: "The WARC Format 1.1"
    target: https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/
informative:
  RFC3161:
  RFC7089:
  POLICY:
    title: "SDPP reference witness policy, 2026-12-27"
    target: https://sdpp.net/downloads/witness-policy-2026-12-27.json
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

A key record witness is an independent public service that retrieves a publisher's labeled key record and makes a dated copy available. This document defines the witness requirement for SDPP publishers using unsigned DNS, constrained capture pointers, lookup profiles and a public-record result. A capture is neither current authorization nor proof of continuous publication.

--- middle

# Introduction

An SDPP file carries the public key. A reader can check its fingerprint against live DNS without requesting the key from the publisher's website. DNSSEC is recommended and needs no witness. Publishers with a proven unsigned delegation must confirm independent captures of their labeled records under {{SDPPCORE}}. A verifier can ask archives how far back they observed the same record.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals, as shown here.

# Record location {#location}

The original URL is exactly `https://<d>/.well-known/sdpp/<stem>.txt`. Use {{SDPPCORE}} to validate the original domain `d` and selector `s` and derive the stem from the full expected public key fingerprint `ph`. The stem is the first 20 lowercase Base32 symbols of the 64 decoded digest octets, in groups of four separated by hyphens. It does not replace the selector in DNS or in any record. For example, the core reference vector uses `key1._sdpp.example.org` and `https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt`.

Use the digest of the enclosed key when checking a document. With only a domain and selector, obtain the current nonempty `ph` from DNS first. Never guess a location. Neither a `.pub` file, a DNS service's Web page nor a redirected variant qualifies. The original identity and URL never come from the archive, the contents of a retrieved record, or the name of a local copy.

# Pointers

The unsigned evidence field `wit` follows the complete signature. There are at most four per record, within the existing total of eight. Its value in ABNF {{RFC5234}} is:

~~~
wit-value  = witness-id ":" locator
witness-id = 1*16( %x61-7A / DIGIT / "-" )
locator    = 1*128( ALPHA / DIGIT / "-" / "_" / "." )
~~~

Apply the additional registered restrictions below. Malformed fields are Invalid. Preserve other syntactically valid identifiers but ignore unknown or disabled ones. Adding or removing a well-formed pointer does not change the signing input. For example, `; wit=perma:AB12-CD34` names a link, not a statement by the signer. A verifier MUST NOT use a document-supplied URL, host, or path. Build addresses only from trusted profiles. A pointer alone never supplies a match or conflict. Hints MUST NOT narrow a search, suppress a conflict or replace independent index and capture checks.

# Verification

1. Apply {{SDPPCORE}} first, including signature, digest, key, retirement and live revocation checks. For DNSSEC, do not consult witnesses by default; requested information cannot change that result. Do not use this extension for offline verification or indeterminate delegations. For a proven unsigned delegation require three independent matching DNS records. A disagreement, insufficient answers or a revoked selector cannot be repaired by a witness or publisher. Form the expected labeled line K by inserting `; d=<d>; s=<s>` after `v=SDPP1` in the agreed DNS line, using the exact domain and selector from the verified signature. Retain `a`, the full `ph` and any `na` unchanged.
2. For each enabled index, request captures by the exact URL in {{location}}. Bound index and response sizes, number of replays, time and concurrency. Prefer the newest entries. Do not count hints, calendar listings or hashes as observations. Never submit a save during verification.
3. A usable observation records the witness identifier, capture time in UTC and captured bytes. Require an exact original URL (including scheme, host and path), original and retrieval status 200, an unambiguous valid capture time not in the future, and the unmodified response body from that capture. Reject redirects, replay substitutions and error pages. The body MUST be a `record-file` under {{SDPPCORE}}, at most 512 octets including at most one final LF. No CRLF or alternate host is allowed. Remove only that optional LF. First check syntax and value validity without assuming a match. Then compare every byte of the labeled line to K. A different valid line at that exact URL is a mismatch, including a different domain, selector, algorithm, fingerprint, cutoff or a labeled revocation. Even a `ph` that implies another filename is a mismatch, not a reason to discard the observation or follow a new path. A malformed body or wrong original URL supplies no observation.
4. Combine usable observations across witnesses. Process distinct capture times newest first. A mismatch or revocation at the newest time, including a tie with a match, gives **Unable to verify**. Report the conflict and time; it is not live revocation. Otherwise stop before the first time containing a mismatch. Do not bridge that boundary using an older matching copy. If none matched, there is no run.
5. The earliest matching time in the run is `firstSeen`. Count distinct witnesses with a match in that run. If at least `minWitnesses` qualify, return **Verified (DNS + public record)** and `onRecordSince` equal to `firstSeen`. If that time is later than the verification time minus `threshold` seconds, the verifier MUST also set `recent` and show a new-key warning with the result, including in machine-readable output. The warning does not change the result. If too few witnesses qualify, retain **Verified (DNS, 3 resolvers)** and, if known, show when the key was first seen. With separate prior consent only, an uncorroborated result MAY undergo direct publisher confirmation as specified by the core. An explicit confirmation that fails is not silently ignored.
6. A timeout, inaccessible service, missing capture, invalid response or rate limit supplies no observation; it is not a mismatch. Report which witnesses were consulted, their availability, usable dates and match flags, policy parameters and results. Display "on record since" as the oldest matching observation in the examined run, not the first publication date. Missing dates are unknown, not zero.

The reference policy {{POLICY}} uses one witness and a `threshold` of 2592000 seconds (30 days). These are local choices, not protocol constants. Verifiers supporting this procedure SHOULD run it by default for proven unsigned delegations after the DNS checks. Readers may disable lookups, select services or raise the minimum. A resolver-only result does not certify publisher compliance. Query all selected indexes, not just the first that agrees. Cache observations, not authorization, for at most one day. Scope them by original domain, selector, full fingerprint and witness; recompute matches against the current expected line. Back off on throttling and obey service limits. Never substitute a different service for a disabled one.

An explicitly requested historical diagnostic can use the original key or full fingerprint to find earlier captures even if DNS is unavailable or names another key. Keep these results and caches separate from live checks. A surviving capture cannot establish past or present authorization, change the live result or override revocation.

# Archive relay

A verifier MAY use an explicitly configured archive relay for transport. The relay is not another witness. Disclose reliance on it for capture bytes, dates and completeness. The verifier MUST construct K, validate the response against the original request and make all comparisons and decisions locally. A missing or invalid relay response is unavailability, not agreement or permission to contact the publisher.

The reference relay profile uses HTTPS GET on the configured endpoint with exactly three query parameters, each once: `domain` (canonical `d`), `selector` (`s`) and `ph` (canonical padded Base64 of all 64 public key digest octets). Percent-encode values, including Base64 `+`, `/` and `=`. Send no URL or document-specific fields. The relay validates these inputs and derives the URL as in {{location}}. It queries archives only, never the publisher.

For {{POLICY}}, bound the JSON response to 65536 octets. Require `relayed` true, identical `domain`, `selector` and `ph`, and `url` equal to the independently computed target. Require one entry in `witnesses` for each of `ia`, `arquivo` and `perma`, each with at most eight captures and eight links. For each usable capture require the exact `originalUrl`, `originalStatus` 200, valid UTC `capturedAt`, profile-specific `replayUrl` and the unchanged labeled `record` without its optional LF. Check these values as for direct retrieval. Report cached or truncated results. A relay assertion of a match is insufficient.

# IANA Considerations

IANA is requested to create the "SDPP Witness Identifiers" registry, with Specification Required review. Each registration specifies an identifier, operator, discovery type, exact locator grammar and permanent profile reference. Reviewers should verify bounded retrieval, original URL and date binding, and privacy. Registration is not a trust decision. The initial entries are:

| ID | Operator | Discovery | Locator | Profile |
|---|---|---|---|---|
| ia | Internet Archive | URL | UTC14 | {{ia-profile}} |
| arquivo | Arquivo.pt | URL | UTC14 | {{arquivo-profile}} |
| perma | Perma.cc | URL | GUID | {{perma-profile}} |

UTC14 is fourteen decimal digits denoting a real Gregorian date and time `YYYYMMDDhhmmss` in UTC, year 0001 through 9999, seconds 00 through 59. GUID here means four uppercase ASCII letters or digits, a hyphen, then four more uppercase letters or digits.

## Internet Archive {#ia-profile}

Query `https://web.archive.org/cdx/search/cdx` {{IA}} with the encoded `url`, `output=json`, `fl=timestamp,original,statuscode,digest`, `filter=statuscode:200` and `limit=-9` (the last nine rows). Parse the array after its header. Check `original`, `statuscode` and UTC14 `timestamp` before fetching `https://web.archive.org/web/<timestamp>id_/<url>`. The index groups different schemes and hosts. If browser cross-origin rules block replay, a date from the availability API and a calendar link are informational only.

## Arquivo.pt {#arquivo-profile}

Query `https://arquivo.pt/wayback/cdx` {{ARQUIVO}} with the encoded `url`, `output=json`, `filter==status:200`, `fields=timestamp,url,status,digest`, `sort=reverse` and `limit=9`. Each line is a JSON object. Check `url`, `status` and UTC14 `timestamp`, then fetch `https://arquivo.pt/noFrame/replay/<timestamp>id_/<url>`.

For both CDX profiles, bound the index response to 65536 octets even when the server ignores the limit. Request one extra row to detect truncation. Report truncated history when more than eight rows are returned. After exact URL, status and time checks, replay at most the eight newest distinct eligible timestamps, newest first. Use identity coding where possible. Request raw replays, not rewritten pages, and reject a visible conflicting Memento-Datetime {{RFC7089}}.

## Perma.cc {#perma-profile}

Query `https://perma.cc/timemap/json/<url>` for the exact record URL. Require a public TimeMap entry with a link of the form `https://perma.cc/<GUID>` and a valid UTC creation time. Use the corresponding Web ARChive (WARC) file {{WARC}} from Perma.cc {{PERMA}}. Check that the primary capture is public and explicitly not a user upload. Require the primary HTTP response for the exact target URI, status 200, media type `text/plain` and the original body. Reject an ambiguous response, a secondary resource, a redirect or an upload. Bound both compressed and expanded data.

Require the WARC response time to be valid, not in the future and within 600 seconds of the listed creation time. For a relayed capture require `source` equal to `perma-warc`, `userUpload` false and the exact listed link as `replayUrl`. Use the WARC capture time, rounded down to a whole UTC second, not link creation time, on the common timeline. A qualifying observation counts for matches and conflicts exactly like one from the Internet Archive or Arquivo.pt. Count Perma.cc only once. A pointer, listing, metadata or link alone never qualifies. Without access to qualifying response bytes, offer the link only for explicit human inspection.

# Publisher guidance

Serve the labeled `.txt` line with one final LF as `text/plain` at the exact key record URL with HTTP 200, no redirect and no crawler exclusion. Request preservation by an independent witness. Before using a new key, an unsigned DNS publisher MUST confirm at least one independent matching observation by checking the original URL, date, status and captured bytes as in the verification procedure. A request, queued job, index listing or Perma.cc link is insufficient. A fresh match meets this publication requirement. Under the reference policy a qualifying result carries the new-key warning until the oldest match in the run is `threshold` seconds old. To avoid the warning at first use, obtain the capture that far in advance.

Pointers are optional. Refresh captures periodically. Rotate to a fresh selector and a new key; never reuse a selector. Save the prior full digest and location. Under the unsigned DNS profile, the publisher MUST request a new capture after each record change. Retirement adds `na` at the existing URL. Revocation publishes the labeled line with empty `ph=` and no `na` at that same URL, derived from the saved prior fingerprint, not the empty value. Without the prior fingerprint or key, report the missing location; never guess or delay DNS revocation for archival. A DNSSEC publisher MAY use the same services for audit purposes.

# Security and privacy considerations

The archives are independent observers, not authorities. Archives may accept submissions from anyone, omit or remove captures, show different views, or report wrong dates. This specification makes no assumption that a crawler validated the publisher's TLS certificate at capture time. Gaps, bounded sampling, stale caches and delayed indexing can hide changes or cause false alarms. A compromised service can block an unsigned-domain result or invent apparent age, but cannot supply missing DNS authorization. A common authoritative DNS compromise can fool multiple resolvers. Prefer DNSSEC. A fresh capture shows only that a witness saw the record once. Anyone who briefly controls the domain's DNS and website can obtain one, so the new-key warning tells readers when to confirm an unexpected key with the publisher by other means. A capture is not an RFC 3161 timestamp {{RFC3161}}, proof of possession, proof of historical DNSSEC authorization or proof of who published a file.

Each lookup can reveal the connecting address and time. DNS discloses the domain and selector; an archive query discloses the domain and fingerprint prefix. The labeled file normally associates those with the selector and full public key fingerprint. A relay receives all three and can correlate queries across witnesses. Explain these disclosures before checking and offer an off switch. Use authenticated HTTPS, no credentials, cookies or referrer, no redirects, and respect configured proxies. Never send document bytes, signature, content digest (`bh`) or source URL. Use shared selectors, not per-reader identifiers. A pointer or unusual selector can be a tracking token. Do not automatically visit arbitrary links, fetch the publisher or use a relay selected by the document.

--- back

# Example timeline

Suppose two archives saw the current record 60 and 40 days ago. One then saw a different record 20 days ago, and the other saw the current record again yesterday. Only yesterday's observation counts. Report that date as `firstSeen`, not a continuous 60-day interval. With a 30-day threshold the result is Verified (DNS + public record) with the new-key warning. If the newest observation had instead differed from DNS, the result would be Unable to verify.

# Changes since -03

Requests a bounded window of the latest entries from each CDX service and reports truncation. The index byte limit and replay checks are unchanged.

# Changes since -02

Uses the labeled record and fingerprint-derived URL. Distinguishes malformed captures from conflicting valid lines. Defines archive relay checks and admits qualifying Perma.cc WARC responses on the common timeline, never pointers or uploads.

# Changes since -01

A matching observation no longer needs a minimum age for **Verified (DNS + public record)**. A result whose earliest match is less than `threshold` seconds old carries a new-key warning instead.
