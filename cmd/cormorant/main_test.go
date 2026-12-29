package main

import "testing"

func TestModeFor(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, "gui"},
		{[]string{}, "gui"},
		{[]string{"mcp"}, "mcp"},
		{[]string{"mcp", "--mcp-profile=readonly"}, "mcp"},
		{[]string{"scan", "x.har"}, "cli"},
		{[]string{"findings", "list"}, "cli"},
		{[]string{"--help"}, "cli"},
		{[]string{"version"}, "cli"},
	}
	for _, c := range cases {
		if got := modeFor(c.args); got != c.want {
			t.Errorf("modeFor(%v) = %q, want %q", c.args, got, c.want)
		}
	}
}
