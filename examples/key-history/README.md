# Example key history

`entries.txt` is a complete, valid SDPP key history for the example domain `example.org`. It was made with
throwaway keys that were deleted right afterwards, so nobody can extend it. It follows the publisher procedure in
the draft's "Optional Key History" section: an offline root key, the first signing key endorsed by the root, a
rotation to a new key, and the old key retired and then revoked.

| Entry | Time (UTC) | Change | Signatures |
|---|---|---|---|
| #0 | 2026-01-12 15:00 | `add root` with `r=root`: the offline root key. The first entry is trusted on first use. | `pb` by root |
| #1 | 2026-01-12 15:10 | `add key1`, the first signing key | `pb` by key1, `ob` by root |
| #2 | 2026-09-01 14:00 | `add key2`, the next signing key (a rotation) | `pb` by key2, `ob` by root |
| #3 | 2026-09-01 14:10 | `retire key1` with `na=1790812800` (2026-10-01 00:00): after this cutoff, key1 signatures verify only with a trusted timestamp from before it | `ob` by root |
| #4 | 2026-11-02 16:00 | `revoke key1` | `ob` by root |

- `pb` is the proof of possession: the added key signs its own entry.
- `ob` is the endorsement by the key named in `es`.
- Every entry after the first carries `prev=`, the SHA-512 of the line before it, so no earlier line can be changed
  without breaking the chain.

## Check it

```
sdpp history-verify examples/key-history/entries.txt --domain example.org
```

```
examples/key-history/entries.txt: key history of example.org
  Result       Valid: 5 entries
  Entries      #0  2026-01-12 15:00:00 UTC  add root (root key), first key, trusted on first use
               #1  2026-01-12 15:10:00 UTC  add key1, endorsed by root
               #2  2026-09-01 14:00:00 UTC  add key2, endorsed by root
               #3  2026-09-01 14:10:00 UTC  retire key1 from 2026-10-01 00:00:00 UTC, endorsed by root
               #4  2026-11-02 16:00:00 UTC  revoke key1, endorsed by root
  Keys         root: ML-DSA-87 root key, added #0, first key, active
               key1: ML-DSA-87, added #1, endorsed by root, retired from 2026-10-01 00:00:00 UTC, revoked #4
               key2: ML-DSA-87, added #2, endorsed by root, active
```

You can also open it in the key history checker at <https://sdpp.net/key-history.html>.

The key records that match this history are:

```
key2._sdpp.example.org TXT "v=SDPP1; a=mldsa87; ph=pe7EzYfeO1lHALK0qsI/MNxRiAkkRgrp0cRXz+nswG2rWfaG/aV+4ODQk1y0vgz0uQl2jiyXpQXxYu/0Pgd65w=="
key1._sdpp.example.org TXT "v=SDPP1; a=mldsa87; ph="
```

The root key has no key record and never signs files.

## Make your own

Use new keys and leave out `--time`, so each entry gets the current time. Signatures are hedged, so even the same keys
give different lines.

```
sdpp keygen --domain example.org --selector root --root
sdpp keygen --domain example.org --selector key1
sdpp history-add --history history/entries.txt --domain example.org --selector root --key root.pem --root
sdpp history-add --history history/entries.txt --domain example.org --selector key1 --key key1.pem \
  --endorser root --endorser-key root.pem
sdpp history-log history/entries.txt --out log-messages
```

Later changes work the same way:

- for a rotation, run `sdpp keygen` for the new key, then `sdpp history-add`;
- for a retirement, run `sdpp history-retire --not-after UNIX` and give the key record the same `; na=UNIX`;
- for a revocation, revoke the key record first, then run `sdpp history-revoke`.

## Logging

`sdpp history-log` writes one 32-octet message per entry: the SHA-256 of the entry line without its LF. It also prints
the `sigsum-submit` command that records those messages in the Sigsum transparency log. The log receives only these
hashes, never the entries or keys. For this example they are:

| Entry | SHA-256 (hex) |
|---|---|
| #0 | `8237e30249b8f216f92f84296faffa629bc96e7a9541a3dc5383a1ea226f1df3` |
| #1 | `65a86354d5f6d25e59746746bd1bcfb78c78a9faee0444da8b1abb8fb932bced` |
| #2 | `6e2c452cf85e073abb8d5d8098722716872ff8e4de45259f2b499b04b1a543ef` |
| #3 | `46fc8227997a052f84db8b2b0207fd2921261536ff42e8e05ee30a64cabd0768` |
| #4 | `6e6635412e3a2efdc4db2b35119306c08901efdc00c0f2c2c2567d2f5491dc1a` |

`example.org` is only an example, so these hashes were never submitted to a log. That is why this folder has no
`<n>.proof` files and no `submitter.pub`.

A real publisher serves `entries.txt`, every `<n>.proof` and `submitter.pub` at
`https://<domain>/.well-known/sdpp/history/`. `entries.txt` must be served as `text/plain`, and
`Access-Control-Allow-Origin: *` lets browser checkers read it. Keep its LF line endings: a Git repository that holds
the history needs `.well-known/sdpp/history/** -text` in its `.gitattributes`.

With the proofs in place, `sdpp history-verify history/entries.txt --domain example.org --log` checks each one on
your computer, against the Sigsum trust policy that `submitter.pub` names (by default `sigsum-generic-2025-1`), and
shows since when each entry has been on public record: the time at which the log's witnesses cosigned it. Verifiers
that check the history show the same for its first entry and for the key that signed a file: a record that a lookalike
domain registered last week cannot have. For this folder, which has no proofs, `--log` reports that `submitter.pub` is
unavailable.
