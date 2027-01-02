package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// One unauthenticated request from a fresh process so no previous lookup,
// cached proxy or HTTP connection can hide a broken Windows environment.
func TestWindowsGateAfterEnvironmentClear(t *testing.T) {
	if os.Getenv("AVAULT_OP_NETWORK_CHILD") != "yes" {
		if os.Getenv("GITHUB_ACTIONS") != "true" {
			t.Skip("hosted network check")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsGateAfterEnvironmentClear$")
		cmd.Env = []string{"AVAULT_OP_NETWORK_CHILD=yes"}
		cmd.Stdout = os.Stdout
		check(t, cmd.Run())
		return
	}
	root, err := windows.GetSystemWindowsDirectory()
	check(t, err)
	check(t, os.Setenv("SystemRoot", `X:\not-the-system-directory`))
	check(t, windowsEnvironment())
	if os.Getenv("SystemRoot") != root || os.Getenv("AVAULT_OP_NETWORK_CHILD") != "" {
		t.Fatal("environment was not reconstructed")
	}
	way := installGate()
	way.begin()
	client := http.Client{Timeout: httpDeadline, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	answer, err := client.Get("https://my.1password.com/")
	if err != nil {
		t.Fatal("no HTTP response after environment clear")
	}
	answer.Body.Close()
	if answer.StatusCode < 100 || answer.StatusCode > 599 || way.read().requests != 1 {
		t.Fatal("expected one gated HTTP status")
	}
}
