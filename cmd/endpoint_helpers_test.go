package cmd

import (
	"testing"

	"github.com/Diniboy1123/usque/internal"
)

func TestParseEndpointHost(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "ipv4_with_zero_port", raw: "162.159.198.1:0", want: "162.159.198.1"},
		{name: "ipv4_with_nonzero_port", raw: "162.159.198.2:2408", want: "162.159.198.2"},
		{name: "ipv6_with_zero_port", raw: "[2606:4700:103::1]:0", want: "2606:4700:103::1"},
		{name: "ipv6_with_nonzero_port", raw: "[2606:4700:103::2]:443", want: "2606:4700:103::2"},
		{name: "bare_ipv4", raw: "162.159.198.1", want: "162.159.198.1"},
		{name: "bare_bracketed_ipv6", raw: "[2606:4700:103::1]", want: "2606:4700:103::1"},
		{name: "empty", raw: "   ", wantErr: true},
		{name: "missing_host", raw: ":443", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEndpointHost(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEndpointHost(%q) failed: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("parseEndpointHost(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestL4CommandsExposeSNIAndRegisterExposesYesFlag(t *testing.T) {
	flag := l4SocksCmd.Flags().Lookup("sni-address")
	if flag == nil {
		t.Fatal("l4-socks missing --sni-address flag")
	}
	if flag.Shorthand != "s" || flag.DefValue != internal.L4ConnectSNI {
		t.Fatalf("l4-socks sni-address = (%q, %q), want (\"s\", %q)", flag.Shorthand, flag.DefValue, internal.L4ConnectSNI)
	}

	if l4HTTPProxyCmd.Flags().Lookup("sni-address") == nil {
		t.Fatal("l4-http-proxy missing --sni-address flag")
	}

	yesFlag := registerCmd.Flags().Lookup("yes")
	if yesFlag == nil || yesFlag.Shorthand != "y" {
		t.Fatalf("register missing -y/--yes flag: %v", yesFlag)
	}
}
