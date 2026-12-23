# Example key history

`entries.txt` is a complete, valid SDPP key history for the example domain `example.org`. It was made with
throwaway keys that were deleted right afterwards, so they cannot endorse further changes. It follows the
[key history draft](../../public/drafts/draft-lavista-sdpp-key-history-01.md): an offline root key, the first signing
key endorsed by the root, a rotation to a new key, and the old key retired and then revoked.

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
sdpp history-verify history/entries.txt --domain example.org
```

Later changes work the same way:

- for a rotation, run `sdpp keygen` for the new key, then `sdpp history-add`;
- for a retirement, run `sdpp history-retire --not-after UNIX` and give the key record the same `; na=UNIX`;
- for a revocation, revoke the key record first, then run `sdpp history-revoke`.

## Publishing and monitoring

This is a local example, not a key history published by `example.org`. Publishers using unsigned DNS must keep
this history of their own keys. With DNSSEC it is optional. Serve `entries.txt` at
`https://<domain>/.well-known/sdpp/history/entries.txt` as `text/plain`, and
`Access-Control-Allow-Origin: *` lets browser checkers read it. Keep its LF line endings: a Git repository that holds
the history needs `.well-known/sdpp/history/** -text` in its `.gitattributes`.

For unsigned DNS, publish the updated history before adding a new signing key to DNS. Check that three
independent resolvers agree, serve the same TXT line at `https://<domain>/.well-known/sdpp/<selector>.txt`
and [confirm a matching witness capture](https://sdpp.net/publishers.html#witnesses) before signing.
Archiving `entries.txt` does not replace a capture of the individual key record.

Save a checked copy outside the website. On subsequent checks, use
`sdpp history-verify --domain DOMAIN --dns --pinned saved/entries.txt` to compare the served copy with
DNS and the saved prefix. An unchanged history passes. Review any changes before replacing your copy.
Entry times come from the publisher; a history does not prove a publication date.
