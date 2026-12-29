SDPP Desktop {{VERSION}} ({{PLATFORM}})
==========================================

SDPP Desktop signs and verifies files with the Simple Domain Provenance
Protocol (https://sdpp.net). It is one program that works two ways:

  * Double-click it (or run "sdpp" with no arguments) to open the app in
    its own window. Documents and private keys stay on this computer.
    Verification uses DNS. Website and registration checks are opt-in.
    The publisher's domain setup diagnostic also checks the website record
    and registration dates; the wizard's DNS-only step does not.
    Signing checks DNSSEC by default. Turn off timestamps to sign offline.
    Key files name their domain and selector, so signing asks only for
    the key file and its passphrase.
  * Run "sdpp help" in a terminal for the command-line tool (keygen, sign,
    sign-folder, verify, inspect, preserve, renew, timestamp, ...).

Close the window or click "Quit" in the app to stop it. Run "sdpp app
--browser" to use the app in your web browser instead.

You can send the signed copy privately. Only key information needs to be
public. Before signing, the app asks Cloudflare whether DNS publishes your
key and signs nothing with a different or revoked key. Cloudflare sees the
domain and selector. By default Certum timestamps a hash binding a
validated DNSSEC chain to the signature.
Without a usable chain, DigiCert or Sectigo can timestamp the signature
alone. Each service sees your IP address. Timestamp requests carry a hash
and nonce, not the document. Check warnings before relying on the proof.
After a live DNSSEC check you can choose Preserve verification evidence.
It dates preservation, not signing. Renew before the date shown.

For publishers, DNSSEC is recommended: an authenticated TXT record is
enough. With unsigned DNS, publish the printed DNS value and serve
the hash-named .json file unchanged on your website: HTTP 200,
application/json, no redirect, at most 4096 bytes including exactly
one final LF. Check that three independent resolvers agree, and
confirm a matching archive capture
before signing. See https://sdpp.net/publishers.html for the steps.

DNSSEC verification skips archives. For unsigned DNS, three independent
resolvers must agree before the public record check. Archives see the
key URL and your address, not your document. A matching Internet Archive
or Arquivo.pt capture counts immediately. If the oldest matching copy
is less than 30 days old, the app shows a warning alongside the result.
Use Verify > Options to choose services, set the minimum or skip them.
Publisher confirmation requires separate permission. Keys > Key record
witnesses checks captures, offers manual save links, and can request
public submissions with confirmation. Perma.cc links do not count.

Always rotate to a new selector. On unsigned DNS, request another
capture after retirement or revocation. Do not delay DNS revocation
for an archive. Save the original fingerprint to capture the JSON
revocation at the same URL. Update or retire any legacy website copies
separately. Captures may be permanent.
Keys > Check an existing domain also lets you inspect a renamed public
file offline or explicitly look up the original fingerprint over HTTPS.
Neither diagnostic establishes authorization.

{{FIRST_RUN}}

Contents: {{CONTENTS}}, README.txt (this file), LICENSE, NOTICES.txt
(notices for bundled data and software).
Documentation: https://sdpp.net and apps/sdpp-desktop/README.md in the
SDPP source repository.