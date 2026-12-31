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
	assert.Equal(t, []string{"src/Editor.tsx:4", "src/Editor.tsx:6"}, formFindings(t, "const send = () => { api.post(values) }", "send", `<button onClick={send}>Save</button>`))
	assert.Equal(t, []string{"src/Editor.tsx:4", "src/Editor.tsx:6"}, formFindings(t, "", "() => mutation.mutate(values)", `<button onClick={() => mutation.mutate(values)}>Save</button>`))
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
	assert.Len(t, formFindings(t, "const send = useSave(); const other = (e) => { e.preventDefault() }", "() => send()", `<button onClick={() => send()}>Save</button>`), 2)
	assert.Len(t, formFindings(t, "const send = (v) => api.post(v); const other = (e) => { e.preventDefault() }", "() => send(values)", `<button onClick={() => send(values)}>Save</button>`), 2)
	assert.Empty(t, formFindings(t, "const stop = (e) => e.preventDefault()", submit, `<button onClick={(e) => { stop(e); save(values) }}>Save</button>`))
	assert.Empty(t, formFindings(t, "", submit, `<button type="submit" form="other" onClick={() => save(values)}>Save</button>`), "it submits another form")
	assert.Empty(t, formFindings(t, "", submit, `</form><button onClick={() => save(values)}>Save</button><form>`))
}

func nativeSubmitFindings(t *testing.T, before, form string) []string {
	t.Helper()
	return patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Editor.tsx", "export function Editor({ save, values, onDone }: Props) {\n"+before+"\nreturn (\n"+form+"\n<input name=\"title\" /><button>Save</button></form>)\n}\n")
}

// The browser submits the form as well: the page reloads under the request.
func TestFormSubmitDoubleHandler_NativeSubmit(t *testing.T) {
	for _, form := range []string{
		`<form onSubmit={() => void save(values)}>`,
		`<form onSubmit={(e) => { setBusy(true); save(values) }}>`,
		`<form onSubmit={async (e) => { log(e.type); await save(values) }}>`,
		`<form className="wide" onSubmit={function (e) { save(values) }}>`,
	} {
		assert.Equal(t, []string{"src/Editor.tsx:4"}, nativeSubmitFindings(t, "", form), form)
	}
	for _, before := range []string{
		"const send = async (e: React.FormEvent) => { await save(values) }",
		"const send = useCallback(async () => { await save(values) }, [values])",
		"async function send(e: FormEvent<HTMLFormElement>) { await save(values) }",
	} {
		assert.Equal(t, []string{"src/Editor.tsx:4"}, nativeSubmitFindings(t, before, `<form onSubmit={send}>`), before)
	}
}

func TestFormSubmitDoubleHandler_NoNativeSubmit(t *testing.T) {
	for _, form := range []string{
		`<form onSubmit={(e) => { e.preventDefault(); save(values) }}>`,
		`<form onSubmit={(e) => save(e)}>`,
		`<form onSubmit={(e) => onDone(values, e)}>`,
		`<form onSubmit={save}>`,
		`<form onSubmit={wrapSubmit(save)}>`,
		`<form onSubmit={() => { event.preventDefault(); save(values) }}>`,
		`<form onSubmit={() => { stop(event); save(values) }}>`,
		`<form action="/search" onSubmit={() => track('search')}>`,
		`<form action={send} onSubmit={() => track('search')}>`,
		`<form method="post" onSubmit={() => track('search')}>`,
		`<form {...form.props} onSubmit={() => track('search')}>`,
		`<form onSubmit={() => setBusy(true)}>`,
		`<form onSubmit={(...args) => save(...args)}>`,
		`<form onSubmit={(e) => { e.returnValue = false; save(values) }}>`,
		`<Form onSubmit={() => save(values)}>`,
	} {
		assert.Empty(t, nativeSubmitFindings(t, "", form), form)
	}
	for _, before := range []string{
		"const send = (e) => { e.preventDefault(); save(values) }",
		"const send = wrapSubmit(async (data) => { await save(data) })",
		"const stop = (e) => { e.preventDefault() }; const send = (e) => { stop(e); save(values) }",
		"const send = (e) => { const sent = e; sent.preventDefault(); save(values) }",
		"const send = ({ preventDefault }) => { preventDefault(); save(values) }",
		"const { send } = useEditor()",
	} {
		assert.Empty(t, nativeSubmitFindings(t, before, `<form onSubmit={send}>`), before)
	}
}

// Two components of a file have a handler of the same name, each its own.
func TestFormSubmitDoubleHandler_HandlerOfItsComponent(t *testing.T) {
	remove := "function Remove({ id }: Props) {\n  const submit = async () => { await api.remove(id) }\n  return <Button onClick={submit}>Remove</Button>\n}\n"
	edit := "function Edit({ id }: Props) {\n  const submit = async (e: React.FormEvent) => { e.preventDefault(); await api.update(id) }\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n"
	careless := "function Create({ id }: Props) {\n  const submit = async () => { await api.create(id) }\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n"
	assert.Empty(t, patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Editor.tsx", remove+edit))
	assert.Equal(t, []string{"src/Editor.tsx:7"}, patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Editor.tsx", edit+careless))
}

// A property of the component is not the function of the file named alike.
func TestFormSubmitDoubleHandler_HandlerIsAProperty(t *testing.T) {
	outer := "async function submit() { await api.save() }\n"
	for _, component := range []string{
		"export function Edit({ submit }: Props) {\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n",
		"export function Edit() {\n  const { submit } = useEditor()\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n",
	} {
		assert.Empty(t, patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Edit.tsx", outer+component), component)
	}
	assert.Equal(t, []string{"src/Edit.tsx:3"}, patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Edit.tsx", outer+"export function Edit() {\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n"))
}

// A call that is given the function is no declaration of it.
func TestFormSubmitDoubleHandler_HandlerPassedOn(t *testing.T) {
	code := "async function submit() { await api.save() }\nexport function Edit() {\n  useHotkeys({ submit })\n  return <form onSubmit={submit}><button>Save</button></form>\n}\n"
	assert.Equal(t, []string{"src/Edit.tsx:4"}, patterntest.LinesOf(t, NewFormSubmitDoubleHandlerRule(), "src/Edit.tsx", code))
}
