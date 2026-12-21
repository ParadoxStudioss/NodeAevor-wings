package server

// Empty preserves stock Panel compatibility. Correlated requests carry 128-bit lowercase hex IDs.
func ValidInstallAttempt(value string) bool {
	if value == "" {
		return true
	}
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
