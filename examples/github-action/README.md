# GitHub Actions signing workflow for SDPP publishers

Copy `sign-documents.yml` to `.github/workflows/` in your repository and edit the values under `env:`. It installs the `sdpp` command-line tool pinned by version and SHA-256, pins each action to a commit, and asks only for the permissions it needs. See the comments for one-time setup.

The `SDPP_KEY_PEM` secret is a key file made by `sdpp keygen`. Its first two lines name the domain and selector it signs for, so the workflow has no domain or selector settings.

| Workflow | What it does | When it runs |
|---|---|---|
| [`sign-documents.yml`](sign-documents.yml) | Signs and timestamps every new or changed file under `documents/` and commits the signatures. | On push to `documents/` |

Before enabling signing, publish the TXT value printed by `sdpp keygen`. DNSSEC is recommended and needs no
website copy or witness. With unsigned DNS, check that three independent resolvers agree, serve the generated
`.json` file unchanged as `application/json` and [confirm a matching archive capture](https://sdpp.net/publishers.html#witnesses).

| DNS TXT at `key1._sdpp.your-domain.example` | HTTPS `/.well-known/sdpp/<stem>.json` |
|---|---|
| `v=SDPP1; a=mldsa87; ph=<fingerprint>` | `{"v":"SDPP1","d":"your-domain.example","s":"key1","a":"mldsa87","p":"<public key>","ph":"<fingerprint>"}` |

Only the website file contains `d`, `s` and the full public key `p`. Check SHA-512 of the decoded key and match the algorithm, full fingerprint and any retirement cutoff to DNS.

The signing workflow asks Cloudflare for the selector and, for DNSSEC, asks Certum to timestamp
the signature and authenticated key record together. The timestamp request contains a hash and
nonce, not the file. Set `SDPP_DNS_EVIDENCE` to `'false'` for signature-only timestamps or
`SDPP_TIMESTAMP` to `'false'` to disable both requests. Use a private repository for private files.

Add a `-text` line to `.gitattributes` for every folder this workflow signs, so that Git never changes a byte.
