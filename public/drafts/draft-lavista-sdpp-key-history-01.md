---
title: "Simple Domain Provenance Protocol (SDPP): Optional Key History"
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
  SIGSUM:
    title: Sigsum documentation
    author:
      - org: Sigsum project
    target: https://www.sigsum.org/docs/
informative:
  RFC9162:
  SDPPVECTORS:
    title: "SDPP test vectors"
    author:
      - name: Juan Lavista Ferres
    target: https://sdpp.net/specifications.html
--- abstract

This optional extension to SDPP defines a signed, hash-chained history of domain key changes, a record pointer, publication and monitoring procedures, and transparency logging. It does not authorize a key or change file verification.

--- middle

# Requirements Language

{::boilerplate bcp14-tagged}

# Optional Key History {#key-history}

DNS shows which key a domain authorizes now. It does not show when a selector appeared, which earlier key approved it, or whether a key record was briefly replaced and then restored. A signing domain MAY publish a **key history**: an append-only sequence of entries, one per key change, each signed with ML-DSA and linked to its predecessor by SHA-512. A hash of each entry is recorded in a public transparency log, an approach adapted from Certificate Transparency {{RFC9162}}, so that monitors can detect unexpected key changes and verifiers can show when a key was added and which key endorsed it.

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

# Conformance

This extension is optional. A conforming history publisher MUST apply the entry, signing, chain, publication and resource rules above. A conforming history verifier MUST validate the complete bounded chain and distinguish warnings from failures. Log support is separately optional; a verifier claiming Sigsum support MUST check proofs offline against independently configured log and witness keys and quorum, never trust a policy merely because the publisher names it, and report the policy name and version or digest used. Monitoring also requires the consistency checks in {{kh-monitoring}}.

Publishers MAY also ask key record witnesses to preserve `entries.txt` and the individual selector files after each change. Only the exact selector `.txt` file can corroborate the live key. These services are not Sigsum log witnesses: log witnesses cosign checkpoints, not key records. A `wit` pointer does not name a history entry and cannot replace a `kh` pointer or log proof.

# Security Considerations

## Key history considerations {#kh-security}

* **Continuity, not ownership:** A key history shows that each change was approved by an earlier key, back to an entry trusted on first use. It does not prove who controls the domain, or that a key was authorized in DNS at any given time. An attacker controlling the web server can append an unendorsed entry, which is flagged, or replace the history or serve different copies to different clients, which monitors that retained earlier copies and the transparency log expose. A legitimate transfer of the domain looks like a hijack, because the new holder cannot endorse its keys.
* **Root keys and stolen keys:** While a root key is active, a stolen signing key cannot endorse another key, although it can still endorse its own retirement or revocation. Without an active root key, any active key can endorse changes, including a retired key that was never revoked; publishers SHOULD record a `revoke` once a retired key is no longer needed. A stolen root key can endorse any key; it is revoked like any other key.
* **Unsigned pointer:** `kh` only indicates where a record claims to fit in a history; it proves nothing about when the record was signed.
* **Classical transparency logs:** Transparency logs available today sign with classical algorithms; Sigsum uses Ed25519 for submitters, logs, and witnesses. The key history therefore keeps everything that conveys authority post-quantum: entries are signed with ML-DSA and chained with SHA-512, and a log receives only a hash. An attacker able to forge the classical signatures could fabricate log proofs, for example to make an entry appear older or to show different observers different log contents, but could not forge an entry, an endorsement, or a link of the chain. Inclusion and consistency proofs use only hashes, so checkpoints that monitors retained before such an attack still expose a rewrite. Publishers SHOULD also record entries in a post-quantum log once one is available; the entries do not change, only the receipts. Verifiers MUST NOT describe log proofs as post-quantum unless the log's signatures are.
* **Time:** `t` is a publisher assertion. A log proof shows only that an entry existed no later than the time at which witnesses meeting the policy's quorum had cosigned a tree head that includes it ({{kh-logging}}). An entry can be much older than its proof, and a quorum of colluding witnesses could misstate the time.
* **Log availability:** A log can stop operating. Published proofs remain checkable offline, and the chain rules need no log.
* **Privacy and resources:** Retrieving a history reveals the client's address and the time to the publisher ({{kh-verifiers}}). A history can require up to 4096 ML-DSA verifications; verifiers enforce the limits in {{kh-limits}} before verifying.

# IANA Considerations

No new allocation is requested. The storage locations and evidence name use the reservations in {{SDPPCORE}}.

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

See `sdpp-keyhistory-vectors-00.json` for entries, endorsements and chain errors, and `sdpp-sigsum-vectors-00.json` for offline proof and policy cases {{SDPPVECTORS}}.
