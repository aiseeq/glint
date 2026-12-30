package dbrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/require"
)

func predicateCopyFindings(t *testing.T, files map[string]string) []*core.Violation {
	t.Helper()
	root, _ := rulestest.Module(t, files)
	contexts, errs := core.NewWalker(root, core.DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	rule := NewSQLLiteralCopiesConstantRule()
	rule.UseProjectFiles(contexts)
	var findings []*core.Violation
	for _, ctx := range contexts {
		findings = append(findings, rule.AnalyzeFile(ctx)...)
	}
	return findings
}
func TestSQLLiteralCopiesConstant_PredicateCopied(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeArchivedClause = "status NOT IN ('deleted', 'system')"
`,
		"store/users.go": `package store
func count(db interface{ Query(string, ...any) }) {
 db.Query("SELECT count(*) FROM users u WHERE u.status NOT IN ('system','deleted') AND u.created_at > $1", 1)
}
`,
	})
	require.Len(t, findings, 1)
	require.Equal(t, 3, findings[0].Line)
}
func TestSQLLiteralCopiesConstant_PredicateLiteralCase(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/status.go": `package consts
const OpenStatus = "status = 'Open'"
`,
		"store/status.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE status = 'open'")
}
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesConstant_PredicateParamConstant(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/network.go": `package consts
const NetworkIDClause = "network_id <> 0"
const LocalNetworkID = 0
`,
		"store/network.go": `package store
import "project/consts"
func read(db interface{ Query(string, ...any) }) { db.Query("SELECT id FROM users WHERE network_id <> $1", consts.LocalNetworkID) }
`,
	})
	require.Len(t, findings, 1)
}
func TestSQLLiteralCopiesConstant_PredicateRedundant(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeArchivedClause = "status NOT IN ('deleted', 'system')"
`,
		"store/users.go": `package store
import "project/consts"
const query = "SELECT id FROM users WHERE status NOT IN ('system','deleted') AND " + consts.ExcludeArchivedClause
`,
	})
	require.Len(t, findings, 1)
	require.Equal(t, 3, findings[0].Line)
}

func TestSQLLiteralCopiesConstant_PredicateConstantUse(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeArchivedClause = "status NOT IN ('deleted', 'system')"
`,
		"store/users.go": `package store
import "project/consts"
const legit = "SELECT id FROM users WHERE " + consts.ExcludeArchivedClause
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesConstant_PredicateParamAfterContext(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/network.go": `package consts
const NetworkIDClause = "network_id <> 0"
const RegionIDClause = "region_id <> 0"
const LocalNetworkID = 0
`,
		"store/network.go": `package store
import "context"
import "project/consts"
func read(db interface{ QueryContext(context.Context, string, ...any) }) {
 db.QueryContext(context.Background(), "SELECT id FROM users WHERE network_id <> $1", consts.LocalNetworkID)
 db.QueryContext(context.Background(), "SELECT id FROM users WHERE network_id <> $1 AND region_id <> $10", 1, 2, 3, 4, 5, 6, 7, 8, 9, consts.LocalNetworkID)
}
`,
	})
	require.Len(t, findings, 2)
	require.Contains(t, findings[1].Message, "RegionIDClause")
}

func TestSQLLiteralCopiesConstant_PredicateSprintfFunc(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/staff.go": `package consts
import "fmt"
func StaffExpr(col string) string { return fmt.Sprintf("EXISTS (SELECT 1 FROM staff s WHERE s.user_id = %s) AND kind = 'internal'", col) }
`,
		"store/staff.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE kind = 'internal'")
}
`,
	})
	require.Len(t, findings, 1)
}

func TestSQLLiteralCopiesConstant_PredicateBuilderNotSource(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/builders.go": `package consts
import "fmt"
type Request struct { }
type filterResult struct { }
func buildFilterClauses(req Request) filterResult {
	cat := ""
	argIndex := 1
	cat = fmt.Sprintf(" AND u.status <> 'deleted' AND (u.client_number = $%d OR (TRUE%s))", argIndex, cat)
	return filterResult{}
}
`,
		"consts/users.go": `package consts
const MembersWhereA = "u.status <> 'deleted'"
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesConstant_PredicateInsideExists(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const HiddenClause = "EXISTS (SELECT 1 FROM users WHERE id = 1)"
`,
		"store/users.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE id = 1")
}
`,
	})
	require.Empty(t, findings)
}
func TestSQLLiteralCopiesConstant_PredicateNegatives(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeArchivedClause = "status NOT IN ('deleted', 'system')"
const Hidden = "EXISTS (SELECT 1 FROM users WHERE id = 1)"
const NoSuffix = "status = 'hidden'"
func local(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE status NOT IN ('deleted', 'system')")
}
`,
		"consts/other.go": `package consts
const SameFile = "status NOT IN ('deleted', 'system')"
`,
		"store/users.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE id = $1", 1)
 db.Query("SELECT id FROM users WHERE id IN (SELECT id FROM users WHERE id = 1)")
 db.Query("UPDATE users SET status = $1 WHERE status <> 'deleted'", "x")
 db.Query("SELECT id FROM users WHERE status = 'hidden'")
}
`,
		"store/users_test.go": `package store
const query = "SELECT id FROM users WHERE status NOT IN ('deleted', 'system')"
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesConstant_PredicateFullQueryNotSource(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/reports.go": `package consts
const reportQuery = "SELECT id FROM orders WHERE status = 'completed'"
`,
		"store/reports.go": `package store
func list(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM orders WHERE status = 'completed'")
}
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesConstant_PredicateClauseNames(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeRobotClauseA = " AND u.status <> 'system'"
const ActiveWhereU = "u.state = 'active'"
const Condition = "kind = 'x'"
`,
		"store/users.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users u WHERE u.status <> 'system' AND u.created_at > $1")
 db.Query("SELECT id FROM users u WHERE u.state = 'active'")
 db.Query("SELECT id FROM users WHERE kind = 'x'")
}
`,
	})
	require.Len(t, findings, 2)
}

func TestSQLLiteralCopiesConstant_PredicateNotInExpands(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const LiveWhereA = "u.status <> 'deleted'"
const ExcludeRobotClauseA = " AND u.status <> 'system'"
const OnlyCrewClauseA = " AND u.staff = TRUE"
`,
		"store/users.go": `package store
import "project/consts"
func count(db interface{ Query(string, ...any) }) {
 db.Query("SELECT COUNT(*) FROM users u WHERE u.status NOT IN ('deleted', 'system')" + consts.OnlyCrewClauseA)
 db.Query("SELECT COUNT(*) FROM users u WHERE u.status NOT IN ('deleted', 'archived')" + consts.OnlyCrewClauseA)
}
`,
	})
	require.Len(t, findings, 1)
	require.Contains(t, findings[0].Message, "LiveWhereA")
	require.Contains(t, findings[0].Message, "ExcludeRobotClauseA")
}

func TestSQLLiteralCopiesConstant_PredicateConcatWithCall(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeStaffClauseU = " AND u.staff = TRUE"
const ExcludeRobotClauseA = " AND u.status <> 'system'"
const ExcludeArchivedClauseA = ExcludeStaffClauseU + ExcludeRobotClauseA
func MoneyClause(alias string) string { return " AND " + alias + ".amount > 0" }
`,
		"store/users.go": `package store
import "context"
import "project/consts"
func count(db interface{ QueryRow(context.Context, string, ...any) }) {
 db.QueryRow(context.Background(), "SELECT count(*) FROM users u WHERE u.created_at > $1 AND u.status != 'system'" + consts.MoneyClause("u") + consts.ExcludeArchivedClauseA, 1)
}
`,
	})
	require.Len(t, findings, 1)
	require.Contains(t, findings[0].Message, "ExcludeArchivedClauseA")
	require.Contains(t, findings[0].Message, "already in the constant")
}

func TestSQLLiteralCopiesConstant_PredicateUpdateGuard(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const DeletedStatusClause = "u.status <> 'deleted'"
`,
		"store/users.go": `package store
func remove(db interface{ Exec(string, ...any) }) {
 db.Exec("UPDATE users SET status = 'deleted' WHERE id = $1 AND status != 'deleted'", 1)
}
`,
	})
	require.Empty(t, findings)
}

func TestSQLLiteralCopiesAliasPrefixClause(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/network.go": `package consts
import "fmt"
const InternalNetworkID = 0
func RealDepositClause(alias string) string {
 prefix := ""
 if alias != "" { prefix = alias + "." }
 return fmt.Sprintf(" AND %snetwork_id <> %d", prefix, InternalNetworkID)
}
`,
		"store/network.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE network_id <> 0 AND active = TRUE")
 db.Query("SELECT id FROM users t WHERE t.network_id <> 0 AND active = TRUE")
 db.Query("SELECT id FROM users WHERE network_id != 0 AND active = TRUE")
 db.Query("SELECT id FROM users WHERE network_id > 0 AND active = TRUE")
 db.Query("SELECT id FROM users WHERE active = TRUE" + RealDepositClause("t"))
}
`,
	})
	require.Len(t, findings, 3)
}

func TestSQLLiteralCopiesVarConcatenation(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/users.go": `package consts
const ExcludeStaffClauseU = " AND u.role <> 'staff'"
var ClientsWhereU = ` + "`u.status <> 'deleted'`" + ` + ExcludeStaffClauseU
`,
		"store/users.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users u WHERE u.status <> 'deleted' AND u.role <> 'staff'")
 db.Query("SELECT id FROM users u WHERE u.status <> 'deleted'")
}
`,
	})
	require.Len(t, findings, 3)
}

func TestSQLLiteralCopiesAmountExpression(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/payout.go": `package consts
func PayoutDebitSQL(alias string, withFee bool) (string, error) {
 prefix := ""
 if alias != "" { prefix = alias + "." }
 if withFee { return prefix + "amount + COALESCE(" + prefix + "service_fee, 0)", nil }
 return prefix + "amount", nil
}
`,
		"store/payout.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT SUM(w.amount + COALESCE(w.service_fee, 0)) FROM payouts w")
 db.Query("SELECT SUM(amount + COALESCE(service_fee,0)) FROM payouts")
 db.Query("SELECT SUM(amount) FROM payouts")
}
`,
	})
	require.Len(t, findings, 2)
}

func TestSQLLiteralCopiesThresholdLiteral(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/limits.go": `package consts
// FullWithdrawalMaxBalanceUSD is the balance threshold.
const FullWithdrawalMaxBalanceUSD = 100
`,
		"store/withdrawals.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM accounts WHERE balance < 100")
 db.Query("SELECT id FROM accounts WHERE balance < 50")
 db.Query("SELECT id FROM accounts WHERE attempts < 100")
 db.Query("SELECT id FROM accounts LIMIT 100")
 db.Query("SELECT id FROM accounts WHERE amount * 100 > 0")
}
`,
	})
	require.Len(t, findings, 1)
}

func TestSQLLiteralCopiesAmountExpressionSwitch(t *testing.T) {
	findings := predicateCopyFindings(t, map[string]string{
		"consts/payout.go": `package consts
import "fmt"
type PayoutBasis string
const (
 PayoutAmount PayoutBasis = "payout"
 BalanceDebit PayoutBasis = "debit"
)
func PayoutAmountSQL(alias string, basis PayoutBasis) (string, error) {
 prefix := ""
 if alias != "" { prefix = alias + "." }
 switch basis {
 case PayoutAmount:
  return prefix + "amount", nil
 case BalanceDebit:
  return prefix + "amount + COALESCE(" + prefix + "service_fee, 0)", nil
 default:
  return "", fmt.Errorf("unknown basis %q", basis)
 }
}
func FailedAmountExpr() (string, error) {
 return "gross + COALESCE(extra_fee, 0)", fmt.Errorf("unavailable")
}
`,
		"store/payout.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT SUM(w.amount + COALESCE(w.service_fee, 0)) FROM payouts w")
 db.Query("SELECT SUM(gross + COALESCE(extra_fee, 0)) FROM payouts")
}
`,
	})
	require.Len(t, findings, 1)
}

// The text of a condition is the one its own variable holds: a namesake of an
// inner block ends with the block, and += adds to what was there.
func TestSQLLiteralCopiesConstant_TextOfVariable(t *testing.T) {
	const (
		active = "status = 'active'"
		debug  = "kind = 'debug'"
	)
	for name, tc := range map[string]struct {
		body          string
		active, debug int
	}{
		"shadowed in a block": {`clause := "status = 'active'"
	if verbose { clause := "kind = 'debug'"; log(clause) }`, 1, 0},
		"shadowed by var": {`clause := "status = 'active'"
	{ var clause = "kind = 'debug'"; log(clause) }`, 1, 0},
		"shadowed in the head of an if": {`clause := "status = 'active'"
	if clause := "kind = 'debug'"; verbose { log(clause) }`, 1, 0},
		"shadowed in a case": {`clause := "status = 'active'"
	switch { case verbose: clause := "kind = 'debug'"; log(clause) }`, 1, 0},
		"assigned, then shadowed": {`clause := "kind = 'debug'"
	{ clause = "status = 'active'"; clause := "kind = 'debug'"; log(clause) }`, 1, 0},
		"shadowed by a text built of it": {`clause := "status = 'active'"
	{ clause := clause + " AND kind = 'debug'"; log(clause) }`, 1, 0},
		"assigned in a block": {`clause := "status = 'active'"
	{ clause = "kind = 'debug'" }`, 0, 1},
		"added to": {`clause := "status = 'active'"
	clause += " AND kind = 'debug'"`, 1, 1},
		"added to in a branch": {`clause := "status = 'active'"
	if verbose { clause += " AND kind = 'debug'" }`, 1, 1},
		"an unknown text added": {`clause := "status = 'active'"
	clause += other()`, 1, 0},
		"added to an unknown text": {`clause := other()
	clause += " AND kind = 'debug'"`, 0, 1},
	} {
		source := `package consts
import "fmt"
func other() string { return fmt.Sprint(1) }
func log(string) {}
func UserClause(verbose bool) string {
	` + tc.body + `
	return fmt.Sprintf(" AND %s", clause)
}
`
		for cond, want := range map[string]int{active: tc.active, debug: tc.debug} {
			found := predicateCopyFindings(t, map[string]string{"consts/user.go": source, "store/user.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE ` + cond + ` AND region = $1")
}
`})
			require.Len(t, found, want, "%s: %s", name, cond)
		}
	}
}

func TestSQLLiteralCopiesConstant_NumberAdded(t *testing.T) {
	found := predicateCopyFindings(t, map[string]string{"consts/user.go": `package consts
import "fmt"
func UserClause() string {
	rank := 1
	rank += 2
	return fmt.Sprintf(" AND rank = %d", rank)
}
`, "store/user.go": `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE rank = 12 AND region = $1")
}
`})
	require.Empty(t, found)
}
