//go:build !windows

package ops

func decodeNativeOutput(output []byte) string { return string(output) }
