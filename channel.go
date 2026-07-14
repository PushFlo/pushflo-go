package pushflo

import "strings"

// Channel slug rules (parity with the TS SDK):
//   - lowercase letters, digits, and hyphens only
//   - no leading/trailing hyphens
//   - no consecutive hyphens
//   - length 1..128

const maxChannelSlugLen = 128

// SlugValidation is the detailed result of ValidateChannelSlug.
type SlugValidation struct {
	Valid      bool
	Error      string
	Suggestion string
}

// IsValidChannelSlug reports whether s is a valid channel slug.
func IsValidChannelSlug(s string) bool {
	return ValidateChannelSlug(s).Valid
}

// ValidateChannelSlug validates s and, when invalid, returns a reason and a
// best-effort corrected suggestion.
func ValidateChannelSlug(s string) SlugValidation {
	if s == "" {
		return SlugValidation{Valid: false, Error: "Channel slug must not be empty."}
	}
	if len(s) > maxChannelSlugLen {
		return SlugValidation{
			Valid:      false,
			Error:      "Channel slug must be at most 128 characters.",
			Suggestion: ToChannelSlug(s),
		}
	}

	var bad []rune
	for _, r := range s {
		if !isSlugRune(r) {
			bad = append(bad, r)
		}
	}
	if len(bad) > 0 {
		return SlugValidation{
			Valid: false,
			Error: "Channel slug contains invalid characters: " + string(bad) +
				". Only lowercase letters, numbers, and hyphens are allowed.",
			Suggestion: ToChannelSlug(s),
		}
	}
	if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return SlugValidation{Valid: false, Error: "Channel slug must not start or end with a hyphen.", Suggestion: ToChannelSlug(s)}
	}
	if strings.Contains(s, "--") {
		return SlugValidation{Valid: false, Error: "Channel slug must not contain consecutive hyphens.", Suggestion: ToChannelSlug(s)}
	}
	return SlugValidation{Valid: true}
}

// ToChannelSlug converts an arbitrary string into a valid slug: lowercased,
// invalid characters replaced with hyphens, consecutive hyphens collapsed,
// leading/trailing hyphens trimmed, and truncated to 128 characters.
func ToChannelSlug(s string) string {
	s = strings.ToLower(s)

	var b strings.Builder
	prevHyphen := false
	for _, r := range s {
		if isSlugRune(r) {
			b.WriteRune(r)
			prevHyphen = false
			continue
		}
		// Non-slug rune becomes a single hyphen separator.
		if !prevHyphen {
			b.WriteByte('-')
			prevHyphen = true
		}
	}

	out := strings.Trim(b.String(), "-")
	if len(out) > maxChannelSlugLen {
		out = strings.Trim(out[:maxChannelSlugLen], "-")
	}
	return out
}

func isSlugRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
}
