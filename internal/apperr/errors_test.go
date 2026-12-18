package apperr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

func TestAsAppErrorAndExitCodes(t *testing.T) {
	ae := New(CodeUnsafeWriteDenied, "blocked", 3)
	if got := AsAppError(fmt.Errorf("wrapped: %w", ae)); got != ae {
		t.Fatalf("expected unwrapped AppError, got %+v", got)
	}

	myErr := &mysql.MySQLError{Number: 1146, SQLState: [5]byte{'4', '2', 'S', '0', '2'}, Message: "Table 'app.missing' doesn't exist"}
	gotMy := AsAppError(myErr)
	if gotMy.Code != CodeQueryFailed || !strings.Contains(gotMy.Message, "1146") {
		t.Fatalf("expected MySQL error mapped to QUERY_FAILED, got %+v", gotMy)
	}

	// Exit codes
	if c := ExitCodeForReceipt("query", NewReceipt(StateQuerySucceeded)); c != 0 {
		t.Fatalf("expected exit 0 for QUERY_SUCCEEDED, got %d", c)
	}
	if c := ExitCodeForReceipt("exec", NewReceipt(StateOutcomeUnknown)); c != 6 {
		t.Fatalf("expected exit 6 for OUTCOME_UNKNOWN, got %d", c)
	}
	if c := ExitCodeForReceipt("exec", Receipt{State: StateBlocked, ErrorCode: CodeAuditChainBroken}); c != 7 {
		t.Fatalf("expected exit 7 for AUDIT_CHAIN_BROKEN, got %d", c)
	}
	if c := ExitCodeForReceipt("query", Receipt{State: StateBlocked, ErrorCode: CodeInvalidArgument}); c != 2 {
		t.Fatalf("expected exit 2 for INVALID_ARGUMENT, got %d", c)
	}
	if c := ExitCodeForReceipt("query", Receipt{State: StateBlocked, ErrorCode: CodeConnectionFailed}); c != 4 {
		t.Fatalf("expected exit 4 for CONNECTION_FAILED, got %d", c)
	}
	if c := ExitCodeForReceipt("status", Receipt{State: StateRolledBack, ErrorCode: CodeQueryFailed}); c != 0 {
		t.Fatalf("expected exit 0 for status on non-BLOCKED receipt, got %d", c)
	}

	// SanitizeMessage strips NUL and truncates > 1024 bytes
	long := strings.Repeat("a", 1200) + "\x00"
	san := SanitizeMessage(long)
	if strings.ContainsRune(san, '\x00') || len(san) > 1028 {
		t.Fatalf("unexpected SanitizeMessage output len=%d", len(san))
	}
	// SanitizeMessage preserves valid UTF-8 boundary when truncating multi-byte characters
	cjk := "x" + strings.Repeat("中", 400)
	sanCJK := SanitizeMessage(cjk)
	if !utf8.ValidString(sanCJK) {
		t.Fatalf("SanitizeMessage produced invalid UTF-8")
	}

	if !errors.Is(nil, nil) {
		t.Fatal("unreachable")
	}
}

func TestAsAppErrorCancellationAndMySQLErrors(t *testing.T) {
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		ae := AsAppError(err)
		if ae.Code != CodeQueryCancelled || ae.ExitCode != 5 {
			t.Fatalf("expected CodeQueryCancelled/5 for %v, got %s/%d", err, ae.Code, ae.ExitCode)
		}
	}
	for _, errno := range []uint16{1317, 3024, 1969} {
		ae := AsAppError(&mysql.MySQLError{Number: errno, Message: "interrupted"})
		if ae.Code != CodeQueryCancelled || ae.ExitCode != 5 {
			t.Fatalf("expected CodeQueryCancelled/5 for MySQL errno %d, got %s/%d", errno, ae.Code, ae.ExitCode)
		}
	}
	ae := AsAppError(&mysql.MySQLError{Number: 1064, Message: "syntax error"})
	if ae.Code != CodeQueryFailed || ae.ExitCode != 4 {
		t.Fatalf("expected CodeQueryFailed/4 for MySQL errno 1064, got %s/%d", ae.Code, ae.ExitCode)
	}
}

func TestSanitizeMessageRedactionAndExitCodeConsistency(t *testing.T) {
	cases := []struct {
		in     string
		secret string
	}{
		{"dial mysql://admin:s3cr3tPw@10.0.0.1:3306/app failed", "s3cr3tPw"},
		{"dial mysql://admin:p@ss@10.0.0.1:3306/app failed", "p@ss"},
		{"dial mysql://admin:p@s@s@10.0.0.1:3306/app failed", "p@s@s"},
		{"root:topSecret!@tcp(127.0.0.1:3306)/app access denied", "topSecret!"},
		{"root:p@ss@tcp(127.0.0.1:3306)/app access denied", "p@ss"},
		{"root:p@s@s@unix(/tmp/m.sock)/app access denied", "p@s@s"},
		{"connect failed: root:abc:def(1) 2@agentdb_tcp(127.0.0.1:3306)/app", "abc:def(1) 2"},
		{"connect failed: password=myPass123 host=10.0.0.1", "myPass123"},
		{"connect failed: password='myPass123' host=10.0.0.1", "myPass123"},
		{`connect failed: password="my pass 99" host=10.0.0.1`, "my pass 99"},
	}
	for _, tc := range cases {
		got := SanitizeMessage(tc.in)
		if strings.Contains(got, tc.secret) {
			t.Fatalf("SanitizeMessage leaked secret %q in %q", tc.secret, got)
		}
		if !strings.Contains(got, "***") {
			t.Fatalf("expected redacted marker *** in %q", got)
		}
	}
	gotPrefix := SanitizeMessage("connect failed: root:abc:def(1) 2@agentdb_tcp(127.0.0.1:3306)/app")
	if !strings.HasPrefix(gotPrefix, "connect failed: root:***@agentdb_tcp(") {
		t.Fatalf("unexpected DSN redaction prefix: %q", gotPrefix)
	}
	if ae := New(CodeInternalError, "connect failed: root:s3cr3t@agentdb_tcp(127.0.0.1:3306)/app", 4); strings.Contains(ae.Message, "s3cr3t") {
		t.Fatalf("apperr.New did not sanitize message: %q", ae.Message)
	}

	for _, code := range []string{CodeInternalError, CodeQueryFailed, CodeReplicaLagExceeded, CodeCausalWaitTimeout} {
		if got := ExitCodeForReceipt("query", Receipt{State: StateBlocked, ErrorCode: code}); got != 4 {
			t.Fatalf("expected exit 4 for BLOCKED %s, got %d", code, got)
		}
	}
	if got := ExitCodeForReceipt("query", Receipt{State: StateBlocked, ErrorCode: CodeQueryCancelled}); got != 5 {
		t.Fatalf("expected exit 5 for BLOCKED %s, got %d", CodeQueryCancelled, got)
	}
	if got := ExitCodeForReceipt("exec", Receipt{State: StateBlocked, ErrorCode: CodeStatelessWriteBlocked}); got != 3 {
		t.Fatalf("expected exit 3 for BLOCKED %s, got %d", CodeStatelessWriteBlocked, got)
	}
	if got := ExitCodeForReceipt("server add", Receipt{State: StateBlocked, ErrorCode: CodePolicyRejected}); got != 3 {
		t.Fatalf("expected exit 3 for BLOCKED %s, got %d", CodePolicyRejected, got)
	}
	if got := ExitCodeForReceipt("exec", Receipt{State: StateBlocked, ErrorCode: CodeHumanApprovalRequired}); got != 3 {
		t.Fatalf("expected exit 3 for BLOCKED %s, got %d", CodeHumanApprovalRequired, got)
	}
	if DefaultNextAction(CodeHumanApprovalRequired) == "" {
		t.Fatalf("expected non-empty DefaultNextAction for %s", CodeHumanApprovalRequired)
	}

	nested := NormalizeJSONNumbers([][]any{{json.Number("9007199254740993")}}, false).([][]any)
	if n, ok := nested[0][0].(int64); !ok || n != 9007199254740993 {
		t.Fatalf("expected int64(9007199254740993) in [][]any, got %T %v", nested[0][0], nested[0][0])
	}
	u64 := NormalizeJSONNumbers(json.Number("18446744073709551615"), true)
	if v, ok := u64.(uint64); !ok || v != 18446744073709551615 {
		t.Fatalf("expected uint64(18446744073709551615), got %T %v", u64, u64)
	}
}
