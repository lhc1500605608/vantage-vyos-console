//go:build windows

package ops

import (
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

var procGetOEMCP = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP")

// decodeNativeOutput converts Windows ping/tracert OEM code page output to UTF-8.
func decodeNativeOutput(output []byte) string {
	if len(output) == 0 {
		return ""
	}
	if utf8.Valid(output) {
		return string(output)
	}
	codePageValue, _, _ := procGetOEMCP.Call()
	codePage := uint32(codePageValue)
	if codePage == 0 || codePage == 65001 {
		return string(output)
	}
	size, err := windows.MultiByteToWideChar(codePage, 0, &output[0], int32(len(output)), nil, 0)
	if err != nil || size == 0 {
		return string(output)
	}
	wide := make([]uint16, size)
	written, err := windows.MultiByteToWideChar(codePage, 0, &output[0], int32(len(output)), &wide[0], size)
	if err != nil || written == 0 {
		return string(output)
	}
	return string(utf16.Decode(wide[:written]))
}
