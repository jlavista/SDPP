# GitHub Actions examples for SDPP publishers

Copy a workflow to `.github/workflows/` in your repository and edit the values under `env:`. Each one installs the `sdpp` command-line tool pinned by version and SHA-256, pins every action to a commit, and asks only for the permissions it needs. The comments at the top of each file explain the one-time setup.

| Workflow | What it does | When it runs |
|---|---|---|
| [`sign-documents.yml`](sign-documents.yml) | Signs and timestamps every new or changed file under `documents/` and commits the signatures. | On push to `documents/` |
| [`key-history-monitor.yml`](key-history-monitor.yml) | Checks a domain’s signed history against DNS and the previously pinned copy. Fails when a change needs attention. | Every day, or by hand |

Before enabling signing, publish the key record in DNS. DNSSEC is recommended and needs no website copy,
history or witness. With unsigned DNS, publish the [signed history](https://sdpp.net/publishers.html#key-history)
first, check that three independent resolvers agree, serve the same key record over HTTPS and
[confirm a matching archive capture](https://sdpp.net/publishers.html#witnesses) before using the key.

The signing workflow asks Cloudflare for the selector and, for DNSSEC, asks Certum to timestamp
the signature and authenticated key record together. The timestamp request contains a hash and
nonce, not the file. Set `SDPP_DNS_EVIDENCE` to `'false'` for signature-only timestamps or
`SDPP_TIMESTAMP` to `'false'` to disable both requests. Use a private repository for private files.

Monitoring the history is optional and does not change file verification.
Create the entries offline using `sdpp history-add`, `history-retire` and `history-revoke`, then serve
`entries.txt` from `/.well-known/sdpp/history/`. The monitor needs no signing key.

Review the first copy independently. After a successful run the workflow saves `pinned/entries.txt`.
The next run accepts an unchanged copy or a valid extension, not a rewrite or truncation. To detect
even a valid but unapproved addition, maintain a separate `approved/entries.txt` by hand. A single
monitor cannot detect changes it never observes or establish when a key was first published.

Add a `-text` line to `.gitattributes` for every folder these workflows sign or pin, so that Git never changes a byte.
