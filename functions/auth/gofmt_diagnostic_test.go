package auth

import (
	"os/exec"
	"testing"
)

func TestGoFmtDiagnostic(t *testing.T) {
	output, err := exec.Command("gofmt", "-d", "signup_test.go").CombinedOutput()
	if err != nil {
		t.Fatalf("run gofmt diagnostic: %v\n%s", err, output)
	}
	if len(output) != 0 {
		t.Fatalf("signup_test.go gofmt diff:\n%s", output)
	}
}
