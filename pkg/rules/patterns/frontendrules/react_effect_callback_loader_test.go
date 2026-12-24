package frontendrules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The effect only calls a loader the component keeps in useCallback: the
// await and the setter live in the loader, and a slow answer for the old
// selection still lands after the new one.
func TestReactEffectAsyncWithoutCleanupCallbackLoader(t *testing.T) {
	source := `export default function Investments() {
  const [items, setItems] = useState([])
  const [notes, setNotes] = useState({})
  const [rates, setRates] = useState([])
  const loadData = useCallback(async () => {
    const res = await api.getItems(selectedId)
    setItems(res.items)
  }, [selectedId])
  useEffect(() => {
    loadData()
  }, [loadData])
  const loadNotes = useCallback(async (loaded) => {
    const res = await api.getNotes(loaded.map(x => x.id))
    setNotes(res)
  }, [])
  useEffect(() => {
    void loadNotes(items)
  }, [items, loadNotes])
  const requestRef = useRef(0)
  const loadRates = useCallback(async () => {
    const id = ++requestRef.current
    const res = await api.getRates(currency)
    if (id !== requestRef.current) return
    setRates(res)
  }, [currency])
  useEffect(() => {
    loadRates()
  }, [loadRates])
  const loadChains = useCallback(async () => {
    const res = await api.getChains()
    setRates(res)
  }, [])
  useEffect(() => { loadChains() }, [loadChains])
  const reload = useCallback(async () => {
    const res = await api.getSettings()
    setRates(res)
  }, [])
  useEffect(() => {
    if (enabled) void reload()
  }, [enabled, reload])
  const loadWallets = useCallback(async () => {
    const target = portfolioId
    const res = await api.getWallets(target)
    if (selectedRef.current !== target) return
    setRates(res)
  }, [portfolioId])
  useEffect(() => { void loadWallets() }, [loadWallets])
  const loadBalances = useCallback(async () => {
    if (!isAuthenticated) return
    const res = await api.getBalances()
    setRates(res)
  }, [isAuthenticated])
  useEffect(() => { void loadBalances() }, [loadBalances])
  const persist = useCallback(async () => {
    await api.recordConsent({ version: pending.version })
    setRates([])
  }, [user?.email])
  useEffect(() => { void persist() }, [persist])
  const loadPage = useCallback(async () => {
    const offset = (page - 1) * size
    const res = await api.getItems({ offset, status })
    setRates(res)
  }, [page, status])
  useEffect(() => { void loadPage() }, [loadPage])
  return null
}
`
	assert.Equal(t, []int{9, 16, 64}, reportedLines(t, NewReactEffectAsyncWithoutCleanupRule(), "app/investments/page.tsx", source))
}

// A dependency that reaches the request only inside a template literal still
// makes the loader ask for something else when it changes.
func TestReactEffectAsyncWithoutCleanupLoaderTemplateURL(t *testing.T) {
	source := `export default function Invoice() {
  const [invoice, setInvoice] = useState(null)
  const loadInvoice = useCallback(async () => {
    const res = await fetch(` + "`/api/invoices/${invoiceId}`" + `)
    setInvoice(await res.json())
  }, [invoiceId])
  useEffect(() => { void loadInvoice() }, [loadInvoice])
  return null
}
`
	assert.Equal(t, []int{7}, reportedLines(t, NewReactEffectAsyncWithoutCleanupRule(), "app/invoice/page.tsx", source))
}

// A hook of the project keeps the generation of the selection and hands out a
// check of it; its own cleanup retires the old one. A loader that asks the
// check before every state write after an await drops the late answer itself.
func TestReactEffectAsyncWithoutCleanupGenerationHook(t *testing.T) {
	const page = `export default function Page() {
  const [rows, setRows] = useState([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const isCurrent = useGeneration(selectedId)
  const load = useCallback(async () => {
    setLoading(true)
    try {
      const found = await api.list(selectedId)
      if (!isCurrent()) return
      setRows(found)
    } catch (err) {
      if (!isCurrent()) return
      setError(String(err))
    } finally {
      if (isCurrent()) setLoading(false)
    }
  }, [selectedId, isCurrent])
  useEffect(() => { void load() }, [load])
  return null
}
`
	tests := []struct {
		name, old, new string
		want           []int
	}{
		{name: "every write is behind the check"},
		{name: "blocks and further conditions", old: "if (isCurrent()) setLoading(false)", new: "if (mode && isCurrent()) { setLoading(false) }"},
		{name: "a check that also returns on no rows", old: "if (!isCurrent()) return\n      setRows", new: "if (!isCurrent() || !found) { return }\n      setRows"},
		{name: "catch writes without it", old: "      if (!isCurrent()) return\n      setError", new: "\n      setError", want: []int{19}},
		{name: "finally writes without it", old: "if (isCurrent()) setLoading(false)", new: "setLoading(false)", want: []int{19}},
		{name: "either condition lets the write through", old: "if (isCurrent()) setLoading(false)", new: "if (mode || isCurrent()) setLoading(false)", want: []int{19}},
		{name: "another await after the check", old: "setRows(found)", new: "setRows(await api.details(found))", want: []int{19}},
		{name: "another load after the check", old: "setRows(found)", new: "const more = await api.details(found)\n      setRows(more)", want: []int{20}},
		{name: "the branch where the check failed", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent()) { log() } else { setLoading(false) }", want: []int{19}},
		{name: "a check in another block", old: "if (!isCurrent()) return\n      setRows", new: "if (mode) { if (!isCurrent()) return }\n      setRows", want: []int{19}},
		{name: "leaves when compared with false", old: "if (!isCurrent()) return\n      setRows", new: "if (isCurrent() === false) return\n      setRows"},
		{name: "leaves when compared with true", old: "if (!isCurrent()) return\n      setRows", new: "if (isCurrent() === true) return\n      setRows", want: []int{19}},
		{name: "compared with true", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() === true) setLoading(false)"},
		{name: "not false", old: "if (isCurrent()) setLoading(false)", new: "if (false !== isCurrent()) setLoading(false)"},
		{name: "compared with false", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() === false) setLoading(false)", want: []int{19}},
		{name: "loosely compared with false", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() == false) setLoading(false)", want: []int{19}},
		{name: "false first", old: "if (isCurrent()) setLoading(false)", new: "if (false === isCurrent()) setLoading(false)", want: []int{19}},
		{name: "not true", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() !== true) setLoading(false)", want: []int{19}},
		{name: "true first, not equal", old: "if (isCurrent()) setLoading(false)", new: "if (true != isCurrent()) setLoading(false)", want: []int{19}},
		{name: "compared with a variable", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() === expected) setLoading(false)", want: []int{19}},
		{name: "a negated group", old: "if (isCurrent()) setLoading(false)", new: "if (!(isCurrent() && mode)) setLoading(false)", want: []int{19}},
		{name: "a negated conversion", old: "if (isCurrent()) setLoading(false)", new: "if (!Boolean(isCurrent())) setLoading(false)", want: []int{19}},
		{name: "a group negated beside it", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() && !(found instanceof Map)) setLoading(false)"},
		{name: "a choice beside it", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent() && (mode || !(found.length > 0))) setLoading(false)"},
		{name: "a choice around it", old: "if (isCurrent()) setLoading(false)", new: "if (mode && (isCurrent() || found)) setLoading(false)", want: []int{19}},
		{name: "leaves when false equals it", old: "if (!isCurrent()) return\n      setRows", new: "if (false === isCurrent()) return\n      setRows"},
		{name: "a check of the line above", old: "if (isCurrent()) setLoading(false)", new: "if (isCurrent()) log()\n      setLoading(false)", want: []int{20}},
		{name: "another condition above", old: "if (isCurrent()) setLoading(false)", new: "if (mode || found) log()\n      if (isCurrent()) setLoading(false)"},
		{name: "leaves on another condition below", old: "if (!isCurrent()) return\n      setRows", new: "if (!isCurrent() || found) log()\n      if (mode) return\n      setRows", want: []int{20}},
		{name: "leaves on either condition", old: "if (!isCurrent()) return\n      setRows", new: "if (!isCurrent() || (mode && found.length === 0)) {\n        return\n      }\n      setRows"},
		{name: "a plain function", old: "= useGeneration(selectedId)", new: "= () => selectedId === shown", want: []int{19}},
		{name: "a callback of the component", old: "= useGeneration(selectedId)", new: "= useCallback(() => true, [])", want: []int{19}},
		{name: "not a dependency of the loader", old: "[selectedId, isCurrent]", new: "[selectedId]", want: []int{19}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Contains(t, page, tt.old)
			source := strings.Replace(page, tt.old, tt.new, 1)
			if tt.old == "" {
				source = page
			}
			assert.ElementsMatch(t, tt.want, reportedLines(t, NewReactEffectAsyncWithoutCleanupRule(), "app/page.tsx", source))
		})
	}
}
