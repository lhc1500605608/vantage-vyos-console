package alerts

import "testing"

func TestIsPushPlusSendEndpoint(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://www.pushplus.plus/send", true},
		{"https://pushplus.plus/send/", true},
		{"https://www.pushplus.plus/send?token=x", true},
		{"https://www.pushplus.plus/send/other", false},
		{"https://evil.example/send", false},
		{"https://www.pushplus.plus.evil.example/send", false},
	}
	for _, item := range cases {
		if got := isPushPlusSend(item.url); got != item.want {
			t.Errorf("isPushPlusSend(%q) = %v, want %v", item.url, got, item.want)
		}
	}
}
