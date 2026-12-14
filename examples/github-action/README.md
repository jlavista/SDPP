# GitHub Actions examples for SDPP publishers

Copy a workflow to `.github/workflows/` in your repository and edit the values under `env:`. Each one installs the `sdpp` command-line tool pinned by version and SHA-256, pins every action to a commit, and asks only for the permissions it needs. The comments at the top of each file explain the one-time setup.

| Workflow | What it does | When it runs |
|---|---|---|
| [`sign-documents.yml`](sign-documents.yml) | Signs and timestamps every new or changed file under `documents/` and commits the signatures. | On push to `documents/` |
| [`key-history-log.yml`](key-history-log.yml) | Checks your [key history](https://sdpp.net/key-history.html), logs each entry without a proof in the Sigsum transparency log, and commits the new `<n>.proof` files next to `entries.txt`. | On push of `.well-known/sdpp/history/entries.txt` |
| [`key-history-monitor.yml`](key-history-monitor.yml) | Fetches a domain's served key history and checks it against the chain rules, the key records in DNS, the last copy it pinned, and the Sigsum proofs. Fails, so that GitHub notifies you, when anything needs attention. | Every day, or by hand |

The key history is optional and informational: it never changes a verification result. Both key-history workflows follow the [publisher guide](https://sdpp.net/publishers.html#key-history):

- Only hashes leave the runner. The log receives the 32-byte SHA-256 of each entry line, while the entries, with their keys and signatures, stay on your site.
- The Sigsum submitter key is a dedicated key, stored as a secret. It is never an SDPP signing key or root key.
- `sigsum-generic-2025-1` is the default Sigsum policy, and `sigsum-test-2025-3` is for trials.
- Sigsum's tools come from `sigsum.org/sigsum-go` v1.0.0, installed with `go install`.
- You make history entries on your own computer, where your offline root key is, with `sdpp history-add`, `history-retire` and `history-revoke`, and push `entries.txt`. The key-history workflows only check and log them, and need no SDPP key.

Add a `-text` line to `.gitattributes` for every folder these workflows sign or pin, so that Git never changes a byte.
