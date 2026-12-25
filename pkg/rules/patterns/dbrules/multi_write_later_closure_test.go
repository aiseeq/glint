package dbrules

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const laterClosureImports = "\"net/http\"\n\t\"time\""

const laterClosureShared = `
var _ = time.Second
var _ http.Handler

type Job func(context.Context) error

type item struct {
	name string
	run  func(context.Context) error
}

type Scheduler struct {
	jobs  []func(context.Context) error
	items []item
	refs  []*item
	run   func(context.Context) error
}

func (s *Scheduler) Every(d time.Duration, run func(context.Context) error) { s.jobs = append(s.jobs, run) }
func (s *Scheduler) Named(name string, run func(context.Context) error) {
	s.items = append(s.items, item{name: name, run: run})
}
func (s *Scheduler) Add(it item)                                { s.items = append(s.items, it) }
func (s *Scheduler) AddRef(it *item)                            { s.refs = append(s.refs, it) }
func (s *Scheduler) Traced(run func(context.Context) error) {
	s.refs = append(s.refs, &item{run: func(ctx context.Context) error { return run(ctx) }})
}
func (s *Scheduler) Only(run func(context.Context) error)       {
	it := item{"only", run}
	s.items = append(s.items, it)
}
func (s *Scheduler) Set(run func(context.Context) error)        { s.run = run }
func (s *Scheduler) Hourly(run func(context.Context) error) { s.Every(time.Hour, run) }

func logged(run func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error { return run(ctx) }
}

func same(run func(context.Context) error) func(context.Context) error { return run }

func asJob(run func(context.Context) error) Job {
	return Job(func(ctx context.Context) error { return run(ctx) })
}

func (s *Service) recorded(run func(context.Context) error) Job {
	return func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return run(ctx)
	}
}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { next(w, r) }
}

func confirmed(w http.ResponseWriter, r *http.Request, run http.HandlerFunc) { run(w, r) }
`

func laterClosureSource(body string) string {
	return storeSourceImports(laterClosureImports, laterClosureShared+body)
}

// A function handed over to be run later — a request handler, a wrapper of one, a job
// of a scheduler — is a unit of work of its own: a process that registers it and
// writes once more on its way out has no operation the two writes are parts of.
func TestMultiWriteNoTransactionRule_RegisteredFunctionIsSeparateUnit(t *testing.T) {
	const serve = `
func (s *Service) Serve(ctx context.Context) error {
	s.setup(http.NewServeMux(), &Scheduler{})
	return s.repo.CreateThing(ctx)
}

func (s *Service) setup(mux *http.ServeMux, sched *Scheduler) {
`
	const update = `func(ctx context.Context) error { return s.repo.UpdateThing(ctx) }`
	const handler = `func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) }`
	sources := map[string]string{
		"handler":                       serve + `mux.HandleFunc("/x", ` + handler + `)}`,
		"handler converted":             serve + `mux.Handle("/x", http.HandlerFunc(` + handler + `))}`,
		"handler in a wrapper":          serve + `mux.HandleFunc("/x", wrap(` + handler + `))}`,
		"handler in a variable":         serve + `h := ` + handler + "\nmux.HandleFunc(\"/x\", h)}",
		"handler returned by a builder": serve + `mux.Handle("/x", s.page())}` + "\nfunc (s *Service) page() http.Handler { return http.HandlerFunc(" + handler + `)}`,
		"handler returned as a type with named parameters": serve + `mux.HandleFunc("/x", s.page())}` +
			"\nfunc (s *Service) page() func(w http.ResponseWriter, r *http.Request) { return " + handler + `}`,
		"handler in a table with named parameters": serve + `for _, route := range []struct{ handle func(w http.ResponseWriter, r *http.Request) }{{wrap(` + handler + `)}} {
			mux.HandleFunc("/x", route.handle)
		}}`,
		"handler that runs a callback of its own": serve + `mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
			confirmed(w, r, ` + handler + `)
		})}`,
		"job appended to a field":               serve + `sched.Every(time.Hour, ` + update + `)}`,
		"job appended in a struct":              serve + `sched.Named("x", ` + update + `)}`,
		"job passed on":                         serve + `sched.Hourly(` + update + `)}`,
		"job in a wrapper":                      serve + `sched.Every(time.Hour, logged(` + update + `))}`,
		"job in a converting wrapper":           serve + `sched.Every(time.Hour, asJob(` + update + `))}`,
		"job in two wrappers":                   serve + `sched.Every(time.Hour, logged(asJob(` + update + `)))}`,
		"job converted":                         serve + `sched.Every(time.Hour, Job(` + update + `))}`,
		"job in a wrapper in a struct":          serve + `sched.Add(item{run: logged(` + update + `)})}`,
		"job in a wrapper in a pointer":         serve + `sched.AddRef(&item{run: logged(` + update + `)})}`,
		"job stored in a function in a pointer": serve + `sched.Traced(` + update + `)}`,
		"job stored without a key":              serve + `sched.Only(` + update + `)}`,
		"job returned as it is": serve + `job := same(` + update + `)
			sched.Hourly(job)}`,
		"job from a builder": serve + `sched.Hourly(s.job())}` + "\nfunc (s *Service) job() Job { return Job(" + update + `)}`,
		"job in a wrapper that writes itself after a write": `
func (s *Service) Serve(ctx context.Context, sched *Scheduler) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	sched.Hourly(s.recorded(func(ctx context.Context) error { return nil }))
	return nil
}`,
		"job in a wrapper that writes itself": serve + `sched.Every(time.Hour, s.recorded(func(ctx context.Context) error { return nil }))}`,
	}
	for name, source := range sources {
		sources[name] = laterClosureSource(source)
	}
	found := storeCases(t, sources)
	for name := range sources {
		t.Run(name, func(t *testing.T) { assert.Empty(t, found[name]) })
	}
}

// The same functions still pair the writes that do run in one pass: two in the
// function itself, and one in a callback with one after the call that runs it.
func TestMultiWriteNoTransactionRule_LaterClosureStillReported(t *testing.T) {
	const update = `func(ctx context.Context) error { return s.repo.UpdateThing(ctx) }`
	const both = `
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return s.repo.CreateThing(ctx)
	}`
	sources := map[string]string{
		"two writes in a registered handler": `
func (s *Service) routes(mux *http.ServeMux) {
	mux.HandleFunc("/x", wrap(func(w http.ResponseWriter, r *http.Request) {
		_ = s.repo.UpdateThing(r.Context())
		_ = s.repo.CreateThing(r.Context())
	}))
}`,
		"two writes in a function the handler calls": `
func (s *Service) routes(mux *http.ServeMux) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { _ = s.save(r.Context()) })
}

func (s *Service) save(ctx context.Context) error {` + both,
		"two writes in a job": `
func (s *Service) plan(sched *Scheduler) {
	sched.Every(time.Hour, func(ctx context.Context) error {` + both + `)
}`,
		"two writes in a wrapped job": `
func (s *Service) plan(sched *Scheduler) {
	sched.Every(time.Hour, logged(func(ctx context.Context) error {` + both + `))
}`,
		"callback run inside a registered handler": `
func (s *Service) routes(mux *http.ServeMux) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		confirmed(w, r, func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) })
		_ = s.repo.CreateThing(r.Context())
	})
}`,
		"callback run inside a handler method": `
func (s *Service) serve(w http.ResponseWriter, r *http.Request) {
	confirmed(w, r, func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) })
	_ = s.repo.CreateThing(r.Context())
}`,
		"callback run with the writer of a field": `
type exchange struct {
	w http.ResponseWriter
	r *http.Request
}

func (s *Service) serve(x *exchange) {
	confirmed(x.w, x.r, func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) })
	_ = s.repo.CreateThing(x.r.Context())
}`,
		"callback run with the writer of a method": `
type exchange struct{ parts func() (http.ResponseWriter, *http.Request) }

func (x *exchange) Writer() http.ResponseWriter { w, _ := x.parts(); return w }
func (x *exchange) Request() *http.Request      { _, r := x.parts(); return r }

func (s *Service) serve(x *exchange) {
	confirmed(x.Writer(), x.Request(), func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) })
	_ = s.repo.CreateThing(x.Request().Context())
}`,
		"callback run with a writer of its own type": `
type statusWriter struct{ http.ResponseWriter }

func (s *Service) serve(w *statusWriter, r *http.Request) {
	confirmed(w, r, func(w http.ResponseWriter, r *http.Request) { _ = s.repo.UpdateThing(r.Context()) })
	_ = s.repo.CreateThing(r.Context())
}`,
		"steps collected and run": `
func (s *Service) step() Job { return func(ctx context.Context) error { return s.repo.UpdateThing(ctx) } }

func (s *Service) save(ctx context.Context) error {
	for _, step := range []item{{run: s.step()}, {run: logged(func(ctx context.Context) error { return s.repo.CreateThing(ctx) })}} {
		if err := step.run(ctx); err != nil {
			return err
		}
	}
	return nil
}`,
		"function run by a struct built around it": `
func (it item) exec(ctx context.Context) error { return it.run(ctx) }

func timed(ctx context.Context, run func(context.Context) error) error {
	it := &item{run: func(ctx context.Context) error { return run(ctx) }}
	return it.exec(ctx)
}

func (s *Service) save(ctx context.Context) error {
	if err := timed(ctx, ` + update + `); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"converted function run at once": `
func (j Job) Run(ctx context.Context) error { return j(ctx) }

func newJob(run func(context.Context) error) Job { return Job(run) }

func (s *Service) save(ctx context.Context) error {
	if err := newJob(` + update + `).Run(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"callback run while a job is built": `
func each(run func() error) error { return run() }

func (s *Service) planned(ctx context.Context) Job {
	_ = each(func() error { return s.repo.UpdateThing(ctx) })
	return func(context.Context) error { return nil }
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.Hourly(s.planned(ctx))
	return s.repo.CreateThing(ctx)
}`,
		"callback run by a builder that may return the same": `
func each(run func(context.Context) error) error { return run(context.Background()) }

func (s *Service) planned(ctx context.Context, fast bool) Job {
	if fast {
		return func(context.Context) error { return s.repo.UpdateThing(ctx) }
	}
	_ = each(func(context.Context) error { return s.repo.UpdateThing(ctx) })
	return nil
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.Hourly(s.planned(ctx, true))
	return s.repo.CreateThing(ctx)
}`,
		"callback run by a builder that may return the same after a write": `
func each(run func(context.Context) error) error { return run(context.Background()) }

func (s *Service) planned(ctx context.Context, fast bool) Job {
	if fast {
		return func(context.Context) error { return s.repo.UpdateThing(ctx) }
	}
	_ = each(func(context.Context) error { return s.repo.UpdateThing(ctx) })
	return nil
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	sched.Hourly(s.planned(ctx, true))
	return nil
}`,
		"built function run while another is built": `
func (s *Service) planned(ctx context.Context) Job {
	_ = s.recorded(func(context.Context) error { return nil })(ctx)
	return func(context.Context) error { return nil }
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.Hourly(s.planned(ctx))
	return s.repo.CreateThing(ctx)
}`,
		"two writes in the first of two jobs": `
func (s *Service) plan(sched *Scheduler) {
	sched.Hourly(func(ctx context.Context) error {` + both + `)
	sched.Hourly(` + update + `)
}`,
		"two writes in a job planned by a handler": `
func (s *Service) routes(mux *http.ServeMux, sched *Scheduler) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		sched.Hourly(func(ctx context.Context) error {` + both + `)
	})
}`,
		"wrapped function called at once": `
func (s *Service) save(ctx context.Context) error {
	if err := logged(` + update + `)(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"wrapped function called from a variable": `
func (s *Service) save(ctx context.Context) error {
	run := logged(` + update + `)
	if err := run(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"wrapped function passed to a caller of it": `
func each(ctx context.Context, run func(context.Context) error) error { return run(ctx) }

func (s *Service) save(ctx context.Context) error {
	if err := each(ctx, logged(` + update + `)); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"function both stored and called": `
func (s *Scheduler) Now(ctx context.Context, run func(context.Context) error) error {
	s.jobs = append(s.jobs, run)
	return run(ctx)
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	if err := sched.Now(ctx, ` + update + `); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"wrapper that calls the function as well": `
func warmed(ctx context.Context, run func(context.Context) error) func(context.Context) error {
	_ = run(ctx)
	return func(ctx context.Context) error { return run(ctx) }
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.Hourly(warmed(ctx, ` + update + `))
	return s.repo.CreateThing(ctx)
}`,
		"wrapper that writes called at once": `
func (s *Service) save(ctx context.Context) error {
	if err := s.recorded(func(ctx context.Context) error { return nil })(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}`,
		"callback run while a stored value is built": `
func each(run func() error) error { return run() }

func (s *Service) prepared(ctx context.Context) item {
	_ = each(func() error { return s.repo.UpdateThing(ctx) })
	return item{}
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.items = []item{s.prepared(ctx)}
	return s.repo.CreateThing(ctx)
}`,
		"functions that pass it to each other": `
func even(ctx context.Context, n int, run func(context.Context) error) {
	if n > 0 {
		odd(ctx, n-1, run)
	}
	_ = run(ctx)
}

func odd(ctx context.Context, n int, run func(context.Context) error) { even(ctx, n-1, run) }

func (s *Service) save(ctx context.Context) error {
	even(ctx, 2, func(context.Context) error { return nil })
	odd(ctx, 2, ` + update + `)
	return s.repo.CreateThing(ctx)
}`,
		"write of the wrapper itself after a write": `
func (s *Service) planned(ctx context.Context) Job {
	_ = s.repo.UpdateThing(ctx)
	return func(context.Context) error { return nil }
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	if err := s.repo.CreateThing(ctx); err != nil {
		return err
	}
	sched.Hourly(s.planned(ctx))
	return nil
}`,
		"write of the wrapper itself": `
func (s *Service) planned(ctx context.Context) Job {
	_ = s.repo.UpdateThing(ctx)
	return func(context.Context) error { return nil }
}

func (s *Service) save(ctx context.Context, sched *Scheduler) error {
	sched.Hourly(s.planned(ctx))
	return s.repo.CreateThing(ctx)
}`,
	}
	for name, source := range sources {
		sources[name] = laterClosureSource(source)
	}
	found := storeCases(t, sources)
	for name := range sources {
		t.Run(name, func(t *testing.T) { assert.Len(t, found[name], 1) })
	}
}

// A pair inside a stored function and a pair of a caller are two defects: fixing or
// excusing one says nothing of the other.
func TestMultiWriteNoTransactionRule_PairOfStoredFunctionHidesNoOther(t *testing.T) {
	violations := storeCases(t, map[string]string{"both": laterClosureSource(`
func (s *Service) plan(sched *Scheduler) {
	sched.Set(func(ctx context.Context) error {
		if err := s.repo.UpdateThing(ctx); err != nil {
			return err
		}
		return s.repo.CreateThing(ctx)
	})
}

func (s *Service) start(ctx context.Context, sched *Scheduler) error {
	s.plan(sched)
	if err := s.repo.DeleteThing(ctx); err != nil {
		return err
	}
	return s.repo.CreateThing(ctx)
}

func (s *Service) boot(ctx context.Context, sched *Scheduler) { s.plan(sched) }
`)})["both"]
	require.Len(t, violations, 2)
	assert.Contains(t, violations[0].Message, "plan changes stored state")
	assert.Contains(t, violations[1].Message, "start changes stored state")
}
