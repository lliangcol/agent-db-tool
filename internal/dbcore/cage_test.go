package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"

	"github.com/go-sql-driver/mysql"
)

type fakeGrantRows struct {
	lines []string
	idx   int
	err   error
}

func (r *fakeGrantRows) Columns() []string { return []string{"Grants"} }
func (r *fakeGrantRows) Close() error      { return nil }
func (r *fakeGrantRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.lines) {
		if r.err != nil {
			return r.err
		}
		return io.EOF
	}
	dest[0] = r.lines[r.idx]
	r.idx++
	return nil
}

type fakeGrantQueryer struct {
	baseLines []string
	usingRows driver.Rows
	usingErr  error
	roleLines map[string][]string
	roleErrs  map[string]error
}

func (q *fakeGrantQueryer) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.HasPrefix(query, "SHOW GRANTS FOR CURRENT_USER() USING ") {
		if q.usingErr != nil {
			return nil, q.usingErr
		}
		return q.usingRows, nil
	}
	if strings.HasPrefix(query, "SHOW GRANTS FOR ") {
		role := strings.TrimPrefix(query, "SHOW GRANTS FOR ")
		if err, ok := q.roleErrs[role]; ok {
			return nil, err
		}
		if lines, ok := q.roleLines[role]; ok {
			return &fakeGrantRows{lines: lines}, nil
		}
	}
	return &fakeGrantRows{lines: q.baseLines}, nil
}

func TestVerifyGrantsRawRoleHandling(t *testing.T) {
	ctx := context.Background()

	t.Run("fails closed on non-1064 USING query error", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_admin`@`%` TO `u`@`%`"},
			usingErr:  errors.New("network timeout"),
		}
		err := verifyGrantsRaw(ctx, qc)
		if err == nil {
			t.Fatal("expected error when USING query fails with non-1064 error")
		}
	})

	t.Run("fails closed on USING rows iteration error", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_admin`@`%` TO `u`@`%`"},
			usingRows: &fakeGrantRows{
				lines: []string{"GRANT SELECT ON `app`.* TO `u`@`%`"},
				err:   errors.New("stream broken"),
			},
		}
		err := verifyGrantsRaw(ctx, qc)
		if err == nil {
			t.Fatal("expected error when USING rows iteration fails")
		}
	})

	t.Run("allows MySQL 1064 syntax error for servers without USING", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_ro`@`%` TO `u`@`%`"},
			usingErr:  &mysql.MySQLError{Number: 1064, Message: "You have an error in your SQL syntax"},
		}
		if err := verifyGrantsRaw(ctx, qc); err != nil {
			t.Fatalf("expected 1064 fallback to pass, got %v", err)
		}
	})

	t.Run("fails closed on unsafe role token", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `bad;role`@`%` TO `u`@`%`"},
		}
		err := verifyGrantsRaw(ctx, qc)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected CodeAccountPrivilegesDenied, got %v", err)
		}
	})

	t.Run("blocks dangerous privilege granted via expanded role", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_super`@`%` TO `u`@`%`"},
			usingRows: &fakeGrantRows{
				lines: []string{"GRANT SUPER ON *.* TO `u`@`%`"},
			},
		}
		err := verifyGrantsRaw(ctx, qc)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected CodeAccountPrivilegesDenied, got %v", err)
		}
	})

	t.Run("MariaDB 1064 fallback rejects dangerous privilege granted via role", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_super`@`%` TO `u`@`%`"},
			usingErr:  &mysql.MySQLError{Number: 1064, Message: "You have an error in your SQL syntax"},
			roleLines: map[string][]string{
				"`r_super`@`%`": {"GRANT SUPER ON *.* TO `r_super`@`%`"},
			},
		}
		err := verifyGrantsRaw(ctx, qc)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected CodeAccountPrivilegesDenied on MariaDB role fallback, got %v", err)
		}
	})

	t.Run("MariaDB 1064 fallback rejects dangerous privilege in nested role", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_parent`@`%` TO `u`@`%`"},
			usingErr:  &mysql.MySQLError{Number: 1064, Message: "You have an error in your SQL syntax"},
			roleLines: map[string][]string{
				"`r_parent`@`%`": {"GRANT `r_child`@`%` TO `r_parent`@`%`"},
				"`r_child`@`%`":  {"GRANT FILE ON *.* TO `r_child`@`%`"},
			},
		}
		err := verifyGrantsRaw(ctx, qc)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected CodeAccountPrivilegesDenied on nested MariaDB role, got %v", err)
		}
	})

	t.Run("MariaDB 1064 fallback allows safe role", func(t *testing.T) {
		qc := &fakeGrantQueryer{
			baseLines: []string{"GRANT `r_safe`@`%` TO `u`@`%`"},
			usingErr:  &mysql.MySQLError{Number: 1064, Message: "You have an error in your SQL syntax"},
			roleLines: map[string][]string{
				"`r_safe`@`%`": {"GRANT SELECT ON `app`.* TO `r_safe`@`%`"},
			},
		}
		if err := verifyGrantsRaw(ctx, qc); err != nil {
			t.Fatalf("expected safe MariaDB role to pass, got %v", err)
		}
	})
}

type stubCageDriver struct {
	handler func(query string, args []driver.NamedValue) (driver.Rows, error)
}

func (d *stubCageDriver) Open(string) (driver.Conn, error) {
	return &stubCageConn{handler: d.handler}, nil
}

type stubCageConn struct {
	handler func(query string, args []driver.NamedValue) (driver.Rows, error)
}

func (c *stubCageConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *stubCageConn) Close() error                        { return nil }
func (c *stubCageConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *stubCageConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.handler(query, args)
}

type stubCageRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *stubCageRows) Columns() []string { return r.cols }
func (r *stubCageRows) Close() error      { return nil }
func (r *stubCageRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func init() {
	sql.Register("stub_cage", &stubCageDriver{
		handler: func(query string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(query, "REPLICA STATUS") || strings.Contains(query, "SLAVE STATUS"):
				return &stubCageRows{
					cols: []string{"Replica_IO_Running", "Replica_SQL_Running", "Seconds_Behind_Source"},
					rows: [][]driver.Value{{"Yes", "Yes", "2"}},
				}, nil
			case strings.Contains(query, "WAIT_FOR_EXECUTED_GTID_SET") || strings.Contains(query, "MASTER_GTID_WAIT"):
				if len(args) > 0 && args[0].Value == "gtid-timeout" {
					return &stubCageRows{cols: []string{"res"}, rows: [][]driver.Value{{int64(1)}}}, nil
				}
				return &stubCageRows{cols: []string{"res"}, rows: [][]driver.Value{{int64(0)}}}, nil
			default:
				return &stubCageRows{}, nil
			}
		},
	})
}

func TestCheckReplicaLagAndWaitCausalGTID(t *testing.T) {
	db, err := sql.Open("stub_cage", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	defer conn.Close()

	lag, err := CheckReplicaLag(context.Background(), conn, "mysql", true, 5)
	if err != nil || lag != 2 {
		t.Fatalf("expected lag=2 within budget, got lag=%d err=%v", lag, err)
	}
	if _, err := CheckReplicaLag(context.Background(), conn, "mysql", true, 1); err == nil {
		t.Fatal("expected lag=2 > maxLag=1 to fail")
	}
	if err := WaitCausalGTID(context.Background(), conn, "mysql", "gtid-ok"); err != nil {
		t.Fatalf("expected WaitCausalGTID success, got %v", err)
	}
	if err := WaitCausalGTID(context.Background(), conn, "mariadb", "gtid-timeout"); err == nil {
		t.Fatal("expected WaitCausalGTID timeout error")
	}
}

func TestGrantRoleQuotedONAndTOAndTaintedConn(t *testing.T) {
	ctx := context.Background()
	// Role name containing " ON " in backticks or single quotes must still be expanded and rejected if dangerous
	for _, baseLine := range []string{
		"GRANT `admin on prod`@`%` TO `app`@`%`",
		"GRANT 'admin on prod'@'%' TO 'app'@'%'",
	} {
		qc := &fakeGrantQueryer{
			baseLines: []string{baseLine},
			usingRows: &fakeGrantRows{lines: []string{"GRANT SUPER ON *.* TO `app`@`%`"}},
		}
		err := verifyGrantsRaw(ctx, qc)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected CodeAccountPrivilegesDenied for %q, got %v", baseLine, err)
		}
	}
	// Safe role containing " TO " in backticks must not fail mid-backtick split
	qcSafe := &fakeGrantQueryer{
		baseLines: []string{"GRANT `read to app`@`%` TO `u`@`%`"},
		usingRows: &fakeGrantRows{lines: []string{"GRANT SELECT ON `app`.* TO `u`@`%`"}},
	}
	if err := verifyGrantsRaw(ctx, qcSafe); err != nil {
		t.Fatalf("expected safe role with ' TO ' in backticks to pass, got %v", err)
	}

	// trackedConn tainting must invalidate both IsValid and ResetSession
	tc := &trackedConn{Conn: &stubCageConn{}}
	if !tc.IsValid() {
		t.Fatal("expected clean trackedConn to be valid")
	}
	tc.tainted.Store(true)
	if tc.IsValid() {
		t.Fatal("expected tainted trackedConn IsValid=false")
	}
	if err := tc.ResetSession(ctx); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("expected ErrBadConn on tainted ResetSession, got %v", err)
	}
}

func FuzzCheckGrantLine(f *testing.F) {
	f.Add("GRANT SELECT ON `app`.* TO `ro`@`%`")
	f.Add("GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION")
	f.Add("GRANT `r_admin`@`%` TO `u`@`%`")
	f.Add("GRANT \u017f TO u")
	f.Fuzz(func(t *testing.T, line string) {
		_ = checkGrantLine(line)
		_, _ = extractGrantedRoles(line)
	})
}
