package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

func formFindings(t *testing.T, before, submit, button string) []string {
	t.Helper()
	return patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Editor.tsx", `export function Editor({ save, values }: Props) {
  `+before+`
  return (
    <form onSubmit={`+submit+`}>
      <input name="title" onChange={(e) => save(e.target.value)} />
      `+button+`
    </form>
  )
}
`)
}

// One press of Save calls save from the click and again from the submit.
func TestFormSubmitDoubleHandler(t *testing.T) {
	submit := "(e) => { e.preventDefault(); void save(values) }"
	for _, button := range []string{
		`<button type="submit" onClick={() => void save(values)}>Save</button>`,
		`<button onClick={() => { setBusy(true); save(values) }}>Save</button>`,
		`<Button type="submit" variant="main" onClick={async () => { await save(values) }}>Save</Button>`,
		`<button type={"submit"} disabled={busy > 1} onClick={() => save?.(values)}>Save</button>`,
	} {
		assert.Equal(t, []string{"src/Editor.tsx:6"}, formFindings(t, "", submit, button), button)
	}
	assert.Equal(t, []string{"src/Editor.tsx:6"}, formFindings(t, "const send = () => { api.post(values) }", "send", `<button onClick={send}>Save</button>`))
	assert.Equal(t, []string{"src/Editor.tsx:6"}, formFindings(t, "", "() => mutation.mutate(values)", `<button onClick={() => mutation.mutate(values)}>Save</button>`))
}

func TestFormSubmitDoubleHandler_OneAction(t *testing.T) {
	submit := "(e) => { e.preventDefault(); setBusy(true); void save(values) }"
	for _, button := range []string{
		`<button type="submit">Save</button>`,
		`<button type="button" onClick={() => save(values)}>Save</button>`,
		`<Button onClick={() => save(values)}>Save</Button>`,
		`<button type={kind} onClick={() => save(values)}>Save</button>`,
		`<button {...props} onClick={() => save(values)}>Save</button>`,
		`<button type="submit" onClick={() => track('save')}>Save</button>`,
		`<button type="submit" onClick={() => setBusy(true)}>Save</button>`,
		`<button type="submit" onClick={(e) => { e.preventDefault(); save(values) }}>Save</button>`,
		`<button type="submit" onClick={() => draft.save(values)}>Save</button>`,
	} {
		assert.Empty(t, formFindings(t, "", submit, button), button)
	}
	assert.Empty(t, formFindings(t, "const send = (e: Event) => { e.preventDefault(); api.post(values) }", "send", `<button onClick={send}>Save</button>`))
	assert.Empty(t, formFindings(t, "", "save", `<button onClick={save}>Save</button>`), "what save does with the event is not known")
	touch := "(e) => { e.preventDefault(); dispatch({ type: 'submit' }) }"
	assert.Empty(t, formFindings(t, "", touch, `<button onClick={() => dispatch({ type: 'touch' })}>Save</button>`))
	assert.Len(t, formFindings(t, "", touch, `<button onClick={() => dispatch({ type: 'submit' })}>Save</button>`), 1)
	assert.Empty(t, formFindings(t, "", "form.wrap(onSave)", `<button onClick={form.wrap(onSave)}>Save</button>`), "a form library prevents the default")
	assert.Empty(t, formFindings(t, "const send = useSave()", "send", `<button onClick={(e) => send(e)}>Save</button>`), "send may prevent the default")
	assert.Len(t, formFindings(t, "const send = useSave(); const other = (e) => { e.preventDefault() }", "() => send()", `<button onClick={() => send()}>Save</button>`), 1)
	assert.Len(t, formFindings(t, "const send = (v) => api.post(v); const other = (e) => { e.preventDefault() }", "() => send(values)", `<button onClick={() => send(values)}>Save</button>`), 1)
	assert.Empty(t, formFindings(t, "const stop = (e) => e.preventDefault()", submit, `<button onClick={(e) => { stop(e); save(values) }}>Save</button>`))
	assert.Empty(t, formFindings(t, "", submit, `<button type="submit" form="other" onClick={() => save(values)}>Save</button>`), "it submits another form")
	assert.Empty(t, formFindings(t, "", submit, `</form><button onClick={() => save(values)}>Save</button><form>`))
}
