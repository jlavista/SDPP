module github.com/jlavista/SDPP/apps/sdpp-desktop

go 1.22

require (
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/jlavista/SDPP/libraries/go v0.0.0
	github.com/webview/webview_go v0.0.0-20240831120633-6173450d4dd6
	golang.org/x/term v0.22.0
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/miekg/dns v1.1.62 // indirect
	golang.org/x/mod v0.18.0 // indirect
	golang.org/x/net v0.27.0 // indirect
	golang.org/x/sync v0.7.0 // indirect
	golang.org/x/sys v0.22.0 // indirect
	golang.org/x/text v0.16.0 // indirect
	golang.org/x/tools v0.22.0 // indirect
)

replace github.com/jlavista/SDPP/libraries/go => ../../libraries/go
