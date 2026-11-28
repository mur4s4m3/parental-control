package ipc

import "testing"

func TestParsePAMReply(t *testing.T) {
	cases := []struct {
		line      string
		allowed   bool
		remaining int64
		message   string
	}{
		{"ALLOW 120 within allowed hours\n", true, 120, "within allowed hours"},
		{"ALLOW 0 \n", true, 0, ""},
		{"DENY outside allowed hours\n", false, 0, "outside allowed hours"},
		{"DENY\n", false, 0, ""},
	}
	for _, tc := range cases {
		got, err := parsePAMReply(tc.line)
		if err != nil {
			t.Errorf("parsePAMReply(%q): %v", tc.line, err)
			continue
		}
		if got.Allowed != tc.allowed || got.RemainingSeconds != tc.remaining || got.Message != tc.message {
			t.Errorf("parsePAMReply(%q) = %+v, want allowed=%v remaining=%d message=%q",
				tc.line, got, tc.allowed, tc.remaining, tc.message)
		}
	}
}

func TestParsePAMReplyRejectsGarbage(t *testing.T) {
	for _, line := range []string{"", "MAYBE\n", "ALLOW nope message\n", "deny x\n"} {
		if _, err := parsePAMReply(line); err == nil {
			t.Errorf("parsePAMReply(%q) must fail", line)
		}
	}
}
