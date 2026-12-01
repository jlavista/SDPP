SDPP Desktop {{VERSION}} ({{PLATFORM}})
==========================================

SDPP Desktop signs and verifies files with the Simple Domain Provenance
Protocol (https://sdpp.net). It is one program that works two ways:

  * Double-click it (or run "sdpp" with no arguments) to open the app in
    your web browser. The app runs only on this computer (127.0.0.1); your
    files never leave it, except for DNS lookups when verifying and the
    optional trusted-timestamp request when signing.
  * Run "sdpp help" in a terminal for the command-line tool
    (keygen, sign, sign-folder, verify, inspect, strip, timestamp, ...).

Keep the window that opens with the app: it shows the app's address and
stops the app when closed. Click "Quit" in the app or press Ctrl+C to stop.

{{FIRST_RUN}}

Contents: {{BINARY}} (the program), README.txt (this file), LICENSE.
Documentation: https://sdpp.net and apps/sdpp-desktop/README.md in the
SDPP source repository.
