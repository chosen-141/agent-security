// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

//go:build !windows

package observability

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/solongate/agent-security/packages/cli/cliutil"
	"github.com/solongate/agent-security/packages/core/client"
)

func TestStatsUsage(t *testing.T) {
	u := statsUsage()
	for _, want := range []string{"solongate stats", "overview", "timeseries", "drift"} {
		if !strings.Contains(u, want) {
			t.Errorf("statsUsage() missing %q, got: %s", want, u)
		}
	}
}

func TestRunStatsHelp(t *testing.T) {
	newHome(t)
	c := client.New()
	code, err := RunStats(context.Background(), c, cliutil.Parse([]string{"help"}))
	if err != nil {
		t.Fatalf("RunStats(help): %v", err)
	}
	if code != 0 {
		t.Errorf("code = %d, want 0", code)
	}
}

func TestRunStatsOverviewEmpty(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"default subcommand", nil},
		{"explicit overview", []string{"overview"}},
	}
	for _, c := range cases {
		t.Run(c.name+"/json", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			var code int
			var err error
			out := captureFD(t, 1, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(append(append([]string{}, c.args...), "--json")))
			})
			if err != nil {
				t.Fatalf("RunStats: %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			var s client.Stats
			if jerr := json.Unmarshal([]byte(out), &s); jerr != nil {
				t.Fatalf("output is not valid JSON: %v\noutput: %s", jerr, out)
			}
			if s.TotalCalls != 0 || s.Allowed != 0 || s.Denied != 0 || s.ActivePolicies != 0 {
				t.Errorf("got %+v, want all zero on a fresh store", s)
			}
		})
		t.Run(c.name+"/text", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			var code int
			var err error
			out := captureFD(t, 2, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(c.args))
			})
			if err != nil {
				t.Fatalf("RunStats: %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			for _, want := range []string{"0 calls", "0 allowed", "0 denied"} {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestRunStatsOverviewWithActivity(t *testing.T) {
	newHome(t)
	seedAuditLog(t,
		`{"ts":"2026-01-01T00:00:00Z","tool":"Bash","decision":"ALLOW"}`,
		`{"ts":"2026-01-01T00:01:00Z","tool":"Write","decision":"DENY"}`,
	)
	c := client.New()

	var code int
	var err error
	out := captureFD(t, 2, func() {
		code, err = RunStats(context.Background(), c, cliutil.Parse(nil))
	})
	if err != nil {
		t.Fatalf("RunStats: %v", err)
	}
	if code != 0 {
		t.Errorf("code = %d, want 0", code)
	}
	for _, want := range []string{"2 calls", "1 allowed", "1 denied", "Recent:", "Write", "Bash"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRunStatsTimeseries(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"default period", nil},
		{"explicit period", []string{"--period", "7d"}},
	}
	for _, c := range cases {
		t.Run(c.name+"/json", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			args := append(append([]string{"timeseries"}, c.args...), "--json")
			var code int
			var err error
			out := captureFD(t, 1, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(args))
			})
			if err != nil {
				t.Fatalf("RunStats(timeseries): %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			var ts client.Timeseries
			if jerr := json.Unmarshal([]byte(out), &ts); jerr != nil {
				t.Fatalf("output is not valid JSON: %v\noutput: %s", jerr, out)
			}
		})
		t.Run(c.name+"/text", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			args := append([]string{"timeseries"}, c.args...)
			var code int
			var err error
			out := captureFD(t, 2, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(args))
			})
			if err != nil {
				t.Fatalf("RunStats(timeseries): %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			if !strings.Contains(out, "Timeseries") {
				t.Errorf("output missing %q:\n%s", "Timeseries", out)
			}
		})
	}
}

func TestRunStatsTimeseriesRejectsAnUnknownPeriod(t *testing.T) {
	newHome(t)
	c := client.New()
	code, err := RunStats(context.Background(), c, cliutil.Parse([]string{"timeseries", "--period", "30days"}))
	if code != 1 {
		t.Errorf("code = %d, want 1", code)
	}
	if err == nil || !strings.Contains(err.Error(), `unknown period "30days"`) {
		t.Errorf("err = %v, want it to name the unknown period", err)
	}
}

func TestRunStatsDrift(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"default days", nil},
		{"explicit days", []string{"--days", "3"}},
	}
	for _, c := range cases {
		t.Run(c.name+"/json", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			args := append(append([]string{"drift"}, c.args...), "--json")
			var code int
			var err error
			out := captureFD(t, 1, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(args))
			})
			if err != nil {
				t.Fatalf("RunStats(drift): %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			var d client.Drift
			if jerr := json.Unmarshal([]byte(out), &d); jerr != nil {
				t.Fatalf("output is not valid JSON: %v\noutput: %s", jerr, out)
			}
		})
		t.Run(c.name+"/text", func(t *testing.T) {
			newHome(t)
			cl := client.New()
			args := append([]string{"drift"}, c.args...)
			var code int
			var err error
			out := captureFD(t, 2, func() {
				code, err = RunStats(context.Background(), cl, cliutil.Parse(args))
			})
			if err != nil {
				t.Fatalf("RunStats(drift): %v", err)
			}
			if code != 0 {
				t.Errorf("code = %d, want 0", code)
			}
			if !strings.Contains(out, "Denial drift") {
				t.Errorf("output missing %q:\n%s", "Denial drift", out)
			}
			if !strings.Contains(out, "No denials in window.") {
				t.Errorf("expected the no-denials message on an empty store:\n%s", out)
			}
		})
	}
}

func TestRunStatsUnknownSub(t *testing.T) {
	newHome(t)
	c := client.New()
	var code int
	var err error
	out := captureFD(t, 2, func() {
		code, err = RunStats(context.Background(), c, cliutil.Parse([]string{"bogus"}))
	})
	if err != nil {
		t.Fatalf("RunStats(bogus): %v", err)
	}
	if code != 1 {
		t.Errorf("code = %d, want 1 (cliutil.UnknownSub)", code)
	}
	if !strings.Contains(out, "Unknown stats subcommand") {
		t.Errorf("output missing unknown-subcommand message:\n%s", out)
	}
}
func TestCountsRejectInvalidInputsBeforeReadingRecords(t *testing.T) {
	newHome(t)
	for _, tc := range []struct {
		name, flag string
		run        func(context.Context, *client.Client, cliutil.ParsedArgs) (int, error)
		args       []string
	}{
		{"audit", "limit", RunAudit, nil},
		{"trace", "limit", RunTrace, nil},
		{"stats", "days", RunStats, []string{"drift"}},
	} {
		for _, value := range []string{"", "=0", "=-1", "=5.75", "=NaN", "=1e300", "=18446744073709551616"} {
			t.Run(tc.name+value, func(t *testing.T) {
				argv := append(tc.args, "--"+tc.flag+value)
				out := captureFD(t, 2, func() {
					code, err := tc.run(context.Background(), client.New(), cliutil.Parse(argv))
					if code != 1 || err != nil {
						t.Errorf("got (%d, %v), want usage error", code, err)
					}
				})
				if !strings.Contains(out, "--"+tc.flag) {
					t.Errorf("missing flag in usage error: %q", out)
				}
			})
		}
	}
}

func TestDriftRejectsOverflowOfPreviousWindow(t *testing.T) {
	out := captureFD(t, 2, func() {
		args := cliutil.Parse([]string{"drift", "--days", "60000000000"})
		code, err := RunStats(context.Background(), client.New(), args)
		if code != 1 || err != nil {
			t.Errorf("got (%d, %v), want usage error", code, err)
		}
	})
	if !strings.Contains(out, "--days") {
		t.Errorf("missing --days in usage error: %q", out)
	}
}
