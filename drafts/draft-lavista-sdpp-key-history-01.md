---
title: "Simple Domain Provenance Protocol (SDPP): Public Key History"
abbrev: "SDPP Key History"
docname: draft-lavista-sdpp-key-history-01
category: info
ipr: trust200902
submissiontype: IETF
date: 2026-12-22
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
      Internet-Draft: draft-lavista-sdpp-01
  RFC5234:
  RFC7405:
informative:
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
--- abstract

This document defines a signed, hash-chained history of SDPP domain key changes, an unsigned record pointer, and procedures for publication and monitoring. Publishing history is required for unsigned DNS and optional for DNSSEC. A history does not authorize a key or change file verification.

--- middle

# Requirements Language

{::boilerplate bcp14-tagged}

# Public Key History {#key-history}

DNS shows which key a domain authorizes now. It does not show which earlier key approved a change or whether a key record was briefly replaced and then restored. A **key history** is an append-only sequence of entries, one per key change, signed with ML-DSA and linked by SHA-512. Readers can inspect the endorsements. A monitor can compare the sequence with a previously saved copy and with the key records it observes in DNS.

Under {{SDPPCORE}}, an unsigned DNS publisher MUST maintain this history in addition to obtaining independent witness captures of individual key records. DNSSEC publishers MAY maintain a history for monitoring but do not need one for either live DNSSEC validation or verification of archived DNSSEC evidence. Neither a history nor a witness establishes historical DNS authorization.

The key history is **informational**. It MUST NOT change any verification result defined in {{SDPPCORE}}: a history entry never authorizes a key, a `revoke` entry never yields Revoked, and a missing, unavailable, or invalid history never yields Invalid or Unable to verify. Only core discovery can authorize a key. Participating verifiers MUST report history information separately from the SDPP result.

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

Both use pure ML-DSA with an empty context string, as for signature records. `pb` uses the algorithm `a` of the entry and is verified with `p`; `ob` uses the algorithm and public key recorded in the `add` entry of the endorsing key. Because `KI` differs from every document signing input `I` ({{SDPPCORE}}) at octet index 5, an entry signature can never be accepted as a document signature, or the reverse, even though the same key may produce both. A verifier checks `pb` when parsing an `add` entry.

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
~~~

`entries.txt` contains every entry in order, each followed by one LF, with no blank lines or other content (`kh-file` in {{abnf}}). A published entry MUST NOT be changed or removed. Correct mistakes by appending a new entry. Appends MUST be serialized so that two entries never extend the same predecessor.

Retrieval follows the rules for publisher HTTPS confirmation: the exact validated `d`, default port 443, GET, no credentials, query, fragment, or referrer, and at most one redirect to the same path on the alternate `www` host. A successful response is HTTP 200 with media type `text/plain`. Publishers SHOULD send `Access-Control-Allow-Origin: *`. Any other outcome means the history is unavailable, which does not affect the SDPP result.

## The kh evidence field {#kh-evidence}

A signer that maintains a key history MAY append `; kh=<value>` to the unsigned evidence tail of a signature record, where the value is the canonical Base64 SHA-512 of the newest history entry line at signing time (`kh-evidence` in {{abnf}}). It counts toward the eight evidence fields. Like all unsigned evidence, `kh` can be added, changed, or removed by anyone; it is a pointer, not proof. A record SHOULD carry at most one `kh`. A verifier implementing this section that finds more than one ignores them all and reports the pointer as ambiguous; it MUST NOT treat the record as malformed. Verifiers that do not implement this section ignore `kh` as an unknown evidence field.

Given a valid history, a verifier reports either that the pointer matches no entry, meaning that the history was rewritten after signing or that the pointer was altered, or that it matches entry `j`, meaning that the record claims to have been signed when the history had `j + 1` entries. In the second case, the verifier warns if the signing selector was added after entry `j`, or was revoked at or before entry `j`.

## Verifier behavior {#kh-verifiers}

Retrieving a key history contacts the publisher, including on the DNSSEC path, which otherwise avoids such contact. A verifier of files MUST NOT retrieve a history without user opt-in; tools that check a domain's configuration, and monitors, MAY retrieve it. For the signing selector, a verifier with a valid history reports the stated time of addition; whether it was the first key, was endorsed (and by which key), or was added without endorsement; whether its endorsements trace back to a later unendorsed entry; any retirement cutoff or revocation recorded in the history; and the number of entries and of unendorsed changes. A selector absent from the history, or a key that differs from the one the history records for that selector, is reported as a warning. A verifier MAY retain the newest entry it has seen for each domain and warn when a later copy of the history does not extend it.

## Monitoring {#kh-monitoring}

A monitor periodically retrieves a domain's history, checks the chain rules, compares it with a previously accepted copy, if any, and checks the live key records of every selector in the history or seen in signed content. It SHOULD alert on:

* an invalid history, or a rewrite or truncation of a previously accepted prefix;
* two entries for the same domain with the same `prev`, or two different first entries (a fork);
* an `unendorsed` warning;
* a key record for a selector absent from the history; an active, non-root key with no key record; a key record whose key or retirement cutoff differs from the history; a revocation in DNS not recorded in the history; a key revoked in the history but still published; or a root key published in DNS.

A monitor SHOULD retain the last accepted history independently of the publisher. A later history must contain the same entries in the same order as a prefix; an unchanged history passes this check. Do not replace the saved copy on a failed check. An independently approved copy allows the monitor to flag even a valid but unexpected addition. Without a saved or independently obtained copy, the first observation establishes only a baseline.

## Publisher procedure {#kh-publishers}

Publishers SHOULD start a history with a root key generated and kept offline (`r=root`), followed by the first signing key endorsed by it. Root keys MUST NOT be published in key records or used to sign content. Then:

1. **Add:** append the `add` entry and publish the updated history before publishing the new key record.
2. **Retire:** append a `retire` entry whose `na` equals the `na` published in the key record.
3. **Revoke:** revoke the key record first, because revocation is urgent, then append the `revoke` entry.
4. **Recover:** if every key able to endorse is lost, or the domain changes hands, continue the existing history with an unendorsed `add`, which verifiers and monitors flag. Starting a new history instead appears as a rewrite.

## Limits {#kh-limits}

| Item | Limit |
|---|---|
| Entries per history | 2048 |
| `entries.txt` | 16777216 octets |
| Entry line, excluding its LF | 131072 octets |

A history exceeding a limit is malformed. Checking one entry requires at most two ML-DSA verifications.

# Conformance

A conforming history publisher MUST apply the entry, signing, chain, publication and resource rules above. Checking a history is optional for file verifiers. A conforming history verifier MUST validate the complete bounded chain and distinguish warnings from failures. Monitoring also requires the comparisons in {{kh-monitoring}}.

Publishers MAY additionally archive `entries.txt` and public key files. Only observations of the exact selector `.txt` file can corroborate its live key record under the key record witness rules of {{SDPPCORE}}. A capture of the history or of a `.pub` file does not count. A `wit` pointer locates an observation of a key record, not a history entry; it cannot replace `kh`.

# Security Considerations

## Key history considerations {#kh-security}

* **Continuity, not ownership:** Endorsements link key changes to earlier keys, starting with a key trusted on first use or a later unendorsed addition. They do not prove who controls the domain or that DNS authorized a particular key at any time. A change of ownership can look like a loss of keys.
* **Root keys and stolen keys:** While a root key is active, a stolen signing key cannot endorse another key, although it can still endorse its own retirement or revocation. Without an active root key, any active key can endorse changes, including a retired key that was never revoked; publishers SHOULD record a `revoke` once a retired key is no longer needed. A stolen root key can endorse any key; it is revoked like any other key.
* **Unsigned pointer:** `kh` only indicates where a record claims to fit in a history; it proves nothing about when the record was signed.
* **Different views:** A valid chain by itself cannot establish that all readers saw the same history. Comparing a retained copy can expose a rewrite or truncation of that prefix. Detecting conflicting extensions requires observing both views. A monitor can miss a temporary change between checks.
* **Time:** `t` is a publisher assertion, not independent evidence of publication time. A dated copy is evidence only of what its observer reports seeing. It cannot establish continuous availability or when a key was first authorized.
* **Privacy and resources:** Retrieving a history reveals the client's address and the time to the publisher ({{kh-verifiers}}). A history can require up to 4096 ML-DSA verifications; verifiers enforce the limits in {{kh-limits}} before verifying.

# IANA Considerations

No new allocation is requested. The storage location and evidence name use the reservations in {{SDPPCORE}}.

--- back

# Key History ABNF {#abnf}

This grammar uses {{RFC5234}} and {{RFC7405}}. The rules `domain`, `selector`, `alg-name`, `hash512`, `timestamp` and `b64text` and their semantic constraints come from {{SDPPCORE}}.

~~~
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

Each `kh-line` MUST match `kh-entry`, subject to the presence rules in {{kh-format}}. A `kh` field that fails `kh-evidence` is not a usable pointer.

# Test Vectors

See `sdpp-keyhistory-vectors-00.json` for entries, endorsements, chain errors, forks and comparisons with key records {{SDPPVECTORS}}.
