package helpers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaskJSCommentsAndStrings(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "line comment after code",
			in:   []string{"click() // no waitForTimeout( here"},
			want: []string{"click()                           "},
		},
		{
			name: "jsdoc block spans lines",
			in: []string{
				"/**",
				" * Never write process.env['X']",
				" */",
				"export const a = 1",
			},
			want: []string{
				"   ",
				"                               ",
				"   ",
				"export const a = 1",
			},
		},
		{
			name: "quotes keep delimiters, lose contents",
			in:   []string{`log('bad brace {', "x // y", e)`},
			want: []string{`log('           ', "      ", e)`},
		},
		{
			name: "escaped quote does not end the string",
			in:   []string{`a('it\'s {')`},
			want: []string{`a('       ')`},
		},
		{
			name: "template text masked, holes kept",
			in:   []string{"key={`${wallet.address}-${index}`}"},
			want: []string{"key={`${wallet.address} ${index}`}"},
		},
		{
			name: "template spans lines with nested braces in a hole",
			in: []string{
				"const s = `a {",
				"${fn({ x: '}' })} b }`",
				"if (x) {",
			},
			want: []string{
				"const s = `   ",
				"${fn({ x: ' ' })}    `",
				"if (x) {",
			},
		},
		{
			name: "regex literal after an operator",
			in:   []string{`const re = /['{]/g; x = a / b / c`},
			want: []string{`const re = /    /g; x = a / b / c`},
		},
		{
			name: "jsx closing tag is not a regex",
			in:   []string{`<li key={x.id}>{x.label}</li>`},
			want: []string{`<li key={x.id}>{x.label}</li>`},
		},
		{
			name: "unterminated string ends with its line",
			in:   []string{`<p>Don't {name}</p>`, `if (a) {`},
			want: []string{`<p>Don'` + strings.Repeat(" ", 12), `if (a) {`},
		},
		{
			name: "url inside a string is not a comment",
			in:   []string{`fetch("http://x/y") // call`},
			want: []string{`fetch("          ")` + strings.Repeat(" ", 8)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MaskJSCommentsAndStrings(tt.in)
			require.Equal(t, tt.want, got)
			for i := range got {
				require.Len(t, got[i], len(tt.in[i]), "line %d must keep its length", i)
			}
		})
	}
}

func TestMaskJSCommentsKeepsLiterals(t *testing.T) {
	in := []string{
		"/**",
		" * Object.keys(resp.data) throws",
		" */",
		"await page.waitForLoadState('networkidle') // not 'load'",
		"const u = `${base}/api` /* tail */ + x",
	}
	got := MaskJSComments(in)
	require.Equal(t, strings.Repeat(" ", len(in[1])), got[1])
	require.Equal(t, "await page.waitForLoadState('networkidle')"+strings.Repeat(" ", 14), got[3])
	require.Equal(t, "const u = `${base}/api`            + x", got[4])
}

func TestLooksLikeRegexpShape(t *testing.T) {
	for value, want := range map[string]bool{
		`[A-Za-z0-9_./+=-]{20,}`:    true,
		`[^[:space:]]+`:             true,
		`\S+`:                       true,
		`.*`:                        true,
		`abc{8,64}`:                 true,
		`s3cr3tP4ssw0rdValue123`:    false,
		`p@ss[w]ord!`:               false,
		`Tr0ub4dor&3-correct.horse`: false,
	} {
		require.Equal(t, want, LooksLikeRegexpShape(value), value)
	}
}

// After an arrow an operand is expected: the '/' opens a regex, and a
// backquote in it starts no template. A '>' of JSX still opens nothing.
func TestMaskJSRegexAfterArrow(t *testing.T) {
	assert.Equal(t, []string{
		"const isFence = (line) => /    /.test(line)",
		"const half = (a) =>",
		"  / /.test(a)",
		"const text = `          ` + name",
		"<p>/path</p> ; a >= b / c / d",
	}, MaskJSCommentsAndStrings([]string{
		"const isFence = (line) => /^```/.test(line)",
		"const half = (a) =>",
		"  /`/.test(a)",
		"const text = `import one` + name",
		"<p>/path</p> ; a >= b / c / d",
	}))
}

// A line comment ends on every LineTerminator of ECMAScript, not on LF alone.
func TestMaskJSLineCommentTerminators(t *testing.T) {
	for _, end := range []string{"\r", "\u2028", "\u2029"} {
		assert.Equal(t, []string{
			"f()        " + end + "return /  / + `",
			"           ",
			"` + name",
		}, MaskJSCommentsAndStrings([]string{
			"f() // note" + end + "return /`'/ + `",
			"import text",
			"` + name",
		}), "%q", end)
	}
	assert.Equal(t, []string{"f()         ", "g()"}, MaskJSCommentsAndStrings([]string{"f() // note\r", "g()"}))
	// A terminator ends the word before it as well.
	assert.Equal(t, []string{"return\u2028/ / + a"}, MaskJSCommentsAndStrings([]string{"return\u2028/`/ + a"}))
}

// "/>" after the brace of a JSX attribute closes the tag: what follows on the
// line is code, not a regex. A regex after the '}' of a block stays one.
func TestMaskJSSelfClosingTagAfterBrace(t *testing.T) {
	lines := []string{
		"<A x={1} /> <b onClick={f}>t</b>",
		"<A x={1}/> <b onClick={f}>t</b>",
		"if (a) { f() } /'/.test(s)",
	}
	want := []string{lines[0], lines[1], "if (a) { f() } / /.test(s)"}
	assert.Equal(t, want, MaskJSCommentsAndStrings(lines))
}
