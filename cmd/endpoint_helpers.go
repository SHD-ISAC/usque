package cmd

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// parseEndpointHost extracts an IP or host string from Cloudflare peer endpoints
// such as "162.159.198.1:0", "[2606:4700:103::1]:0", or bare IP addresses.
func parseEndpointHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty endpoint")
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		host = strings.TrimSpace(host)
		if host == "" {
			return "", fmt.Errorf("empty host in endpoint %q", raw)
		}
		return host, nil
	}

	unbracketed := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	if ip := net.ParseIP(unbracketed); ip != nil {
		return ip.String(), nil
	}
	if !strings.ContainsAny(unbracketed, "[] \t\r\n") && unbracketed != "" {
		return unbracketed, nil
	}
	return "", fmt.Errorf("invalid endpoint %q", raw)
}

func isInteractiveStdin() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
