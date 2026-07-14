package pushflo

import "testing"

func TestIsValidChannelSlug(t *testing.T) {
	valid := []string{"my-channel", "channel-123", "a", "orders-user-123"}
	for _, s := range valid {
		if !IsValidChannelSlug(s) {
			t.Errorf("expected %q to be valid", s)
		}
	}
	invalid := []string{"", "My-Channel", "channel:123", "my_channel", "my.channel", "-channel", "channel-", "my--channel"}
	for _, s := range invalid {
		if IsValidChannelSlug(s) {
			t.Errorf("expected %q to be invalid", s)
		}
	}
}

func TestToChannelSlug(t *testing.T) {
	cases := map[string]string{
		"My Channel!":        "my-channel",
		"user:123:messages":  "user-123-messages",
		"  spaced  out  ":    "spaced-out",
		"already-valid":      "already-valid",
		"UPPER_and.symbols$": "upper-and-symbols",
	}
	for in, want := range cases {
		if got := ToChannelSlug(in); got != want {
			t.Errorf("ToChannelSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateChannelSlugSuggestion(t *testing.T) {
	r := ValidateChannelSlug("My:Channel")
	if r.Valid {
		t.Fatal("expected invalid")
	}
	if r.Suggestion != "my-channel" {
		t.Errorf("suggestion = %q, want %q", r.Suggestion, "my-channel")
	}
}

func TestDeriveWSURL(t *testing.T) {
	u, err := deriveWSURL("https://api.pushflo.dev", "pub_abc")
	if err != nil {
		t.Fatal(err)
	}
	// The server authenticates via the ?token= query parameter.
	want := "wss://api.pushflo.dev/ws?token=pub_abc"
	if u != want {
		t.Errorf("deriveWSURL = %q, want %q", u, want)
	}
}
