package duplication

import (
	"testing"
)

// The start of a day in UTC is written with the three values of Date and over
// a variable that holds a time in UTC whichever assignment ran last.
func TestDuplicateFuncOfLibraryInlineExprDay(t *testing.T) {
	day := func(body string) string {
		return "package app\n\nimport \"time\"\n\ntype deal struct{ Closed *time.Time }\n\nfunc payprovDay(t, u time.Time, d deal) time.Time {\n" + body + "}\n"
	}
	const parts = "\treturn time.Date(y, m, d, 0, 0, 0, 0, time.UTC)\n"
	const fields = "\treturn time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)\n"
	checkNearCases(t, inlineExprLibrary, map[string]nearCase{
		"values of Date":                     {"package app\n\nimport \"time\"\n\nfunc payprovDay(t time.Time) time.Time {\n\ty, m, d := t.UTC().Date()\n" + parts + "}\n", "StartDay(t)"},
		"values of a local date":             {"package app\n\nimport \"time\"\n\nfunc payprovDay(t time.Time) time.Time {\n\ty, m, d := t.Date()\n" + parts + "}\n", ""},
		"values in another order":            {"package app\n\nimport \"time\"\n\nfunc payprovDay(t time.Time) time.Time {\n\ty, m, d := t.UTC().Date()\n\treturn time.Date(d, m, y, 0, 0, 0, 0, time.UTC)\n}\n", ""},
		"day moved":                          {"package app\n\nimport \"time\"\n\nfunc payprovDay(t time.Time) time.Time {\n\ty, m, d := t.UTC().Date()\n\td--\n" + parts + "}\n", ""},
		"time replaced after Date":           {"package app\n\nimport \"time\"\n\nfunc payprovDay(t time.Time) time.Time {\n\ty, m, d := t.UTC().Date()\n\tt = time.Now()\n" + parts + "}\n", ""},
		"every value in UTC":                 {day("\tat := t.UTC()\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n" + fields), "StartDay(at)"},
		"value of another variable":          {day("\tnow := t.UTC()\n\tat := now\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n" + fields), "StartDay(at)"},
		"one value not in UTC":               {day("\tat := t.UTC()\n\tif d.Closed != nil {\n\t\tat = *d.Closed\n\t}\n" + fields), ""},
		"first value not in UTC":             {day("\tat := t\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n" + fields), ""},
		"written through a pointer":          {day("\tat := t.UTC()\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n\tp := &at\n\t*p = u\n" + fields), ""},
		"day in place of the year":           {day("\tyear, m, dom := t.UTC().Date()\n\tn := year\n\tif u.IsZero() {\n\t\tn = dom\n\t}\n\treturn time.Date(n, m, dom, 0, 0, 0, 0, time.UTC)\n"), ""},
		"values of each other":               {day("\tat := t.UTC()\n\tb := at\n\tat = b\n\tb = at\n" + fields), ""},
		"read in a function literal":         {day("\tat := t.UTC()\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n\tread := func() time.Time {\n\t" + fields + "\t}\n\tat = u\n\treturn read()\n"), ""},
		"assigned in UTC, read in a literal": {day("\tat := t.UTC()\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n\tread := func() time.Time {\n\t" + fields + "\t}\n\treturn read()\n"), ""},
		"year read before the assignment":    {day("\tat := t.UTC()\n\tyear := at.Year()\n\tif d.Closed != nil {\n\t\tat = d.Closed.UTC()\n\t}\n\treturn time.Date(year, at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)\n"), ""},
	})
}
