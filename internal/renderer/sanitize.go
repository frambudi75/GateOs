package renderer

import (
	"regexp"
	"strings"
)

var (
	validDomainRe    = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	validIfaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// stripControl removes newlines and control characters to prevent config-line injection.
func stripControl(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func isValidDomain(d string) bool {
	return len(d) > 0 && len(d) <= 253 && strings.Contains(d, ".") && validDomainRe.MatchString(d)
}

func isValidIfaceName(s string) bool {
	return len(s) > 0 && len(s) <= 32 && validIfaceNameRe.MatchString(s)
}
