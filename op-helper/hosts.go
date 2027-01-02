package main

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// hostOf gives the host of a website written on an entry: lower case, without scheme, port, path or
// query. What is not plainly a host is left out; so is a name with letters outside ASCII.
func hostOf(website string) (string, bool) {
	text := strings.TrimSpace(website)
	if text == "" {
		return "", false
	}
	if !strings.Contains(text, "://") {
		text = "https://" + text
	}
	parsed, err := url.Parse(text)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" || len(host) > 253 {
		return "", false
	}
	if net.ParseIP(host) != nil {
		return host, true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, char := range []byte(label) {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return "", false
			}
		}
	}
	return host, true
}

// hostsOf gives the hosts of an entry's websites in their order, without doubles, at most maxHosts.
func hostsOf(websites []string) []string {
	hosts := make([]string, 0, len(websites))
	seen := map[string]bool{}
	for _, website := range websites {
		host, ok := hostOf(website)
		if !ok || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
		if len(hosts) == maxHosts {
			break
		}
	}
	return hosts
}

// cutTitle cuts a title at maxTitleBytes without splitting a character.
func cutTitle(title string) string { return cut(title, maxTitleBytes) }

// cut cuts a text at limit bytes without splitting a character.
func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}

// totpPeriod reads the period out of a one-time password field's setup address. The seed in that
// address never leaves this function's caller.
func totpPeriod(setup string) int {
	if parsed, err := url.Parse(strings.TrimSpace(setup)); err == nil && parsed.Scheme == "otpauth" {
		if period, err := strconv.Atoi(parsed.Query().Get("period")); err == nil && period >= 1 && period <= 3600 {
			return period
		}
	}
	return 30
}

// isID says whether text has the form of a 1Password vault or item id.
func isID(text string) bool {
	if len(text) != 26 {
		return false
	}
	for _, char := range []byte(text) {
		if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}

// isFieldID says whether text may be a field id: 1 to 128 bytes, no control character.
func isFieldID(text string) bool {
	if len(text) == 0 || len(text) > 128 || !utf8.ValidString(text) {
		return false
	}
	for _, char := range text {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}
