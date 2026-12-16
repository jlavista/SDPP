SDPP Desktop {{VERSION}} ({{PLATFORM}})
==========================================

SDPP Desktop signs and verifies files with the Simple Domain Provenance
Protocol (https://sdpp.net). It is one program that works two ways:

  * Double-click it (or run "sdpp" with no arguments) to open the app in
    its own window. The app runs only on this computer; your files never
    leave it. Only lookups (DNS, the publisher's key files and key history,
    and the domain's registration date over RDAP) and trusted-timestamp
    requests, which carry only a hash of the signature, go out.
  * Run "sdpp help" in a terminal for the command-line tool (keygen, sign,
    sign-folder, verify, inspect, check-domain, strip, timestamp, ...).

Close the window or click "Quit" in the app to stop it. Run "sdpp app
--browser" to use the app in your web browser instead.

{{FIRST_RUN}}

Contents: {{CONTENTS}}, README.txt (this file), LICENSE, NOTICES.txt
(the notices of the data built into the program).
Documentation: https://sdpp.net and apps/sdpp-desktop/README.md in the
SDPP source repository.