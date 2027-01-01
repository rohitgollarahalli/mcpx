package policy

// CanonicalNumberForTest exposes canonicalNumber to the external test package.
func CanonicalNumberForTest(s string) (string, bool) { return canonicalNumber(s) }

// CheckURLForTest exposes checkURL: 0 ok, 1 internal, 2 unparseable.
func CheckURLForTest(s string) int { return int(checkURL(s)) }
