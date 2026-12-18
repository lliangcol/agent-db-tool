package paths

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func TestAssertOutsideRepo(t *testing.T) {
	// Directory containing .git must be rejected
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	sub := filepath.Join(tmp, "nested", "data")
	if err := AssertOutsideRepo(sub); err == nil {
		t.Fatalf("expected AssertOutsideRepo to reject path inside .git repo")
	}

	// Clean temp dir outside any repo must pass
	clean := t.TempDir()
	if err := AssertOutsideRepo(filepath.Join(clean, "agent-db-tool")); err != nil {
		t.Fatalf("expected clean dir to pass, got: %v", err)
	}
}

func TestResolveHomeAndRejectSymlinks(t *testing.T) {
	t.Setenv("AGENT_DB_HOME", "relative/path")
	if _, err := ResolveHome(); apperr.AsAppError(err).Code != apperr.CodePrivateRootInvalid {
		t.Fatalf("expected PRIVATE_ROOT_INVALID for relative AGENT_DB_HOME, got %v", err)
	}

	home := filepath.Join(t.TempDir(), "adb-home")
	t.Setenv("AGENT_DB_HOME", home)
	resolved, err := ResolveHome()
	if err != nil {
		t.Fatalf("ResolveHome valid dir failed: %v", err)
	}
	if resolved != filepath.Clean(home) {
		t.Fatalf("expected %q, got %q", home, resolved)
	}
	if _, err := os.Stat(filepath.Join(resolved, aclMarkerFile)); err != nil {
		t.Fatalf("expected acl marker file %s: %v", aclMarkerFile, err)
	}

	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	linkDir := filepath.Join(base, "link")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink creation unavailable on this OS/privilege level: %v", err)
	}
	if err := RejectSymlinks(filepath.Join(linkDir, "child")); apperr.AsAppError(err).Code != apperr.CodePrivateRootInvalid {
		t.Fatalf("expected PRIVATE_ROOT_INVALID for symlinked path, got %v", err)
	}

	if runtime.GOOS == "windows" {
		juncDir := filepath.Join(base, "junction")
		if out, jErr := exec.Command("cmd", "/c", "mklink", "/J", juncDir, realDir).CombinedOutput(); jErr != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", jErr, string(out))
		}
		if err := RejectSymlinks(filepath.Join(juncDir, "child")); apperr.AsAppError(err).Code != apperr.CodePrivateRootInvalid {
			t.Fatalf("expected PRIVATE_ROOT_INVALID for Windows junction path, got %v", err)
		}
	}
}

func TestIsAllowedDarwinRootSymlink(t *testing.T) {
	valid := [][2]string{
		{"/var", "private/var"},
		{"/var", "/private/var"},
		{"/tmp", "private/tmp"},
		{"/tmp", "/private/tmp"},
		{"/etc", "private/etc"},
		{"/etc", "/private/etc"},
	}
	for _, tc := range valid {
		if !isAllowedDarwinRootSymlink(tc[0], tc[1]) {
			t.Fatalf("expected %s -> %s to be allowed", tc[0], tc[1])
		}
	}
	invalid := [][2]string{
		{"/var", "/evil"},
		{"/tmp/foo", "private/tmp"},
		{"/Users", "private/var"},
		{"/var", "../private/var"},
	}
	for _, tc := range invalid {
		if isAllowedDarwinRootSymlink(tc[0], tc[1]) {
			t.Fatalf("expected %s -> %s to be rejected", tc[0], tc[1])
		}
	}
}

func TestRejectUNCOrDevicePathAndSafeFileName(t *testing.T) {
	badPaths := []string{
		`\\server\share\a.html`,
		`//server/share/a.html`,
		`/\server\share\a.html`,
		`\/server/share/a.html`,
		`\\?\C:\temp\a.html`,
		`\\.\pipe\foo`,
		`//?/C:/temp/a.html`,
		`//./pipe/foo`,
		`  \\host\share\x  `,
	}
	for _, p := range badPaths {
		if err := RejectUNCOrDevicePath(p); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
			t.Fatalf("expected INVALID_ARGUMENT for %q, got %v", p, err)
		}
	}
	for _, okPath := range []string{`C:\temp\a.html`, `/tmp/report.html`, `report.html`} {
		if err := RejectUNCOrDevicePath(okPath); err != nil {
			t.Fatalf("expected %q to pass UNC check, got %v", okPath, err)
		}
	}

	if _, err := ValidateSafeFileName("../evil.html", ".html"); err == nil {
		t.Fatalf("expected traversal fileName to fail")
	}
	if _, err := ValidateSafeFileName("sub/report.html", ".html"); err == nil {
		t.Fatalf("expected slash fileName to fail")
	}
	if _, err := ValidateSafeFileName("report.txt", ".html"); err == nil {
		t.Fatalf("expected wrong ext to fail")
	}
	if _, err := ValidateSafeFileName(".hidden.html", ".html"); err == nil {
		t.Fatalf("expected leading dot to fail")
	}
	got, err := ValidateSafeFileName("my_report-1.HTML", ".html")
	if err != nil || got != "my_report-1.HTML" {
		t.Fatalf("expected valid filename, got %q err=%v", got, err)
	}

	home := filepath.Join(t.TempDir(), "adb-home")
	dir, err := ResolveReportSandboxDir(home)
	if err != nil {
		t.Fatalf("ResolveReportSandboxDir failed: %v", err)
	}
	if IsInsideDir(dir, home) {
		t.Fatalf("sandbox dir %q must not be inside home %q", dir, home)
	}
}
