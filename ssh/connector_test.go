package ssh_test

import (
	"context"
	"os/exec"
	"testing"
	"time"

	mcpssh "github.com/xiongjiwei/mcp-ssh/ssh"
)

func TestConnector_RunsLocalCommand(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	conn, err := mcpssh.New("bash", "", "", 5*time.Second)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, code, err := conn.Run(ctx, `printf 'stdout'; printf 'stderr' >&2; exit 3 # trailing comment`, 4096)
	if output != "stdoutstderr" || code != 3 || err != nil {
		t.Errorf("got output=%q, code=%d, err=%v", output, code, err)
	}
}
