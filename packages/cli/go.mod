module github.com/solongate/agent-security/packages/cli

go 1.26.11

require (
	github.com/charmbracelet/x/ansi v0.11.6
	github.com/solongate/agent-security/packages/core v0.0.0
	github.com/solongate/agent-security/packages/crypto v0.0.0
	github.com/solongate/agent-security/packages/sandbox v0.0.0-00010101000000-000000000000
	github.com/solongate/agent-security/packages/shared v0.0.0
	golang.org/x/sys v0.49.0
)

require (
	github.com/clipperhouse/displaywidth v0.9.0 // indirect
	github.com/clipperhouse/stringish v0.1.1 // indirect
	github.com/clipperhouse/uax29/v2 v2.5.0 // indirect
	github.com/landlock-lsm/go-landlock v0.10.1 // indirect
	github.com/lucasb-eyer/go-colorful v1.3.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mattn/go-runewidth v0.0.19 // indirect
	kernel.org/pub/linux/libs/security/libcap/psx v1.2.77 // indirect
)

replace github.com/solongate/agent-security/packages/core => ../core

replace github.com/solongate/agent-security/packages/shared => ../shared

replace github.com/solongate/agent-security/packages/sandbox => ../sandbox

replace github.com/solongate/agent-security/packages/crypto => ../crypto
