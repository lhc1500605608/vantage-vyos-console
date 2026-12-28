//go:build linux

package rescue

import "testing"

func TestDecodeProcSocketAddressByteOrder(t *testing.T) {
	cases := []struct {
		token, proto, wantAddr, wantPort string
	}{
		{"0100007F:0050", "tcp", "127.0.0.1", "80"},
		{"00000000:0016", "tcp", "0.0.0.0", "22"},
		{"0101A8C0:01BB", "tcp", "192.168.1.1", "443"},
		{"00000000000000000000000000000000:01BB", "tcp6", "0000:0000:0000:0000:0000:0000:0000:0000", "443"},
		{"00000000000000000000000001000000:0050", "tcp6", "0000:0000:0000:0000:0000:0000:0000:0001", "80"},
	}
	for _, tc := range cases {
		addr, port, ok := decodeProcAddress(tc.token, tc.proto)
		if !ok || addr != tc.wantAddr || port != tc.wantPort {
			t.Errorf("decodeProcAddress(%q,%q) = %q,%q,%t; want %q,%q,true", tc.token, tc.proto, addr, port, ok, tc.wantAddr, tc.wantPort)
		}
	}
}
