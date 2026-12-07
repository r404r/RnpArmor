module github.com/r404r/RnpArmor

go 1.27.4

require (
	github.com/ebitengine/purego v0.11.1
	github.com/egoist/mygo v1.0.0-beta.4
	github.com/richardlehane/mscfb v1.0.4
	golang.org/x/net v0.59.0
	golang.org/x/sys v0.48.0
	golang.org/x/text v0.43.0
)

require (
	github.com/go-text/typesetting v0.3.5 // indirect
	github.com/richardlehane/msoleps v1.0.1 // indirect
	golang.org/x/image v0.46.0 // indirect
)

// The required version stays v1.0.0-beta.4. prepare-mygo copies that module
// and applies third_party/patches/mygo-v1.0.0-beta.4-*.patch. A plain go
// build then uses the same tree as -modfile=out/go.mod.
replace github.com/egoist/mygo => ./out/mygo-v1.0.0-beta.4
