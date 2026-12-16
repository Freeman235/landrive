package ui

import _ "embed"

//go:embed icon.ico
var embeddedClientIcon []byte

// AppIconBytes returns the embedded high-definition multi-resolution client .ico bytes.
func AppIconBytes() []byte {
	return embeddedClientIcon
}
