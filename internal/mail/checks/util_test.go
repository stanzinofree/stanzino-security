package checks

import (
	"net"
	"testing"
)

func TestIsNullMX(t *testing.T) {
	cases := []struct {
		mxs  []*net.MX
		want bool
	}{
		{[]*net.MX{{Host: ".", Pref: 0}}, true},
		{[]*net.MX{{Host: "", Pref: 0}}, true},
		{[]*net.MX{{Host: "mx.example.com.", Pref: 10}}, false},
		{[]*net.MX{{Host: "."}, {Host: "mx.example.com."}}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := isNullMX(c.mxs); got != c.want {
			t.Errorf("isNullMX(%v) = %v, want %v", c.mxs, got, c.want)
		}
	}
}
