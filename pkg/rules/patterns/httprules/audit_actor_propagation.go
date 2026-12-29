package httprules

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
	"golang.org/x/tools/go/types/typeutil"
)

var defaultAuditActorSinks = []string{
	"AppendStatusHistory",
	"CreateWithAudit",
	"CreateOrGet", // graft:leak-ok общее имя, список по умолчанию правила
	"TransitionStatus",
	"ReserveCancellation",
	"MarkPendingReview",
	"SetQuote",
	"MarkSentToGateway",
}

var auditActorParameterNames = map[string]bool{
	"actorUserID":       true,
	"approverUserID":    true,
	"submittedByUserID": true,
	"createdByUserID":   true,
	"operatorUserID":    true,
	"userID":            true,
}

var auditSourceParameterNames = map[string]bool{
	"source":        true,
	"auditSource":   true,
	"historySource": true,
}

var auditActorFieldNames = map[string]bool{
	"CreatedByUserID":   true,
	"SubmittedByUserID": true,
	"ApprovedByUserID":  true,
	"ActorUserID":       true,
	"OperatorUserID":    true,
}

var auditHumanCallNames = map[string]bool{
	"currentUser":       true,
	"authenticatedUser": true,
	"currentAdmin":      true,
}

func init() {
	rules.Register(NewAuditActorPropagationRule())
}

// AuditActorPropagationRule detects loss of human actor and audit source
// attribution before typed audit sinks.
type AuditActorPropagationRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
	sinks map[string]bool
}

// NewAuditActorPropagationRule creates the package-level SSA rule.
func NewAuditActorPropagationRule() *AuditActorPropagationRule {
	return &AuditActorPropagationRule{
		BaseRule: rules.NewBaseRule(
			"audit-actor-propagation",
			"patterns",
			"Detects human actor or audit source attribution lost before audit writes",
			core.SeverityHigh,
		).DeclareSettings(rules.NewSettingSpec("sinks", "string list", "", "HTTP handler sinks that require actor propagation.", []string{"Create", "Update"})),
		sinks: helpers.StringSet(defaultAuditActorSinks),
	}
}

// Configure replaces the default sink names when sinks is explicitly set.
// Callers can supplement the defaults by including them in the configured list.
func (r *AuditActorPropagationRule) Configure(settings map[string]any) error {
	if err := r.BaseRule.Configure(settings); err != nil {
		return err
	}
	sinks, exists, err := r.GetStringListSetting("sinks")
	if err != nil {
		return err
	}
	if !exists {
		sinks = defaultAuditActorSinks
	}
	r.sinks = helpers.StringSet(sinks)
	return nil
}

// AnalyzeFile is a no-op because this rule requires shared package SSA.
func (r *AuditActorPropagationRule) AnalyzeFile(_ *core.FileContext) []*core.Violation {
	return nil
}

// RequiresSSA reports that AnalyzeGoProject requires built SSA and its program.
func (r *AuditActorPropagationRule) RequiresSSA() bool { return true }

// AnalyzeGoProject follows actor and source taint through context-sensitive SSA calls.
func (r *AuditActorPropagationRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	if ctx == nil {
		return nil, errors.New("audit actor propagation: nil Go project context")
	}
	if ctx.Program == nil {
		// A tolerated load in which no package type-checked has no SSA to
		// follow; typed packages without SSA are a loader fault.
		if len(ctx.Packages) == 0 {
			return nil, nil
		}
		return nil, errors.New("audit actor propagation: Go project has no SSA program")
	}
	if ctx.FileSet == nil {
		return nil, errors.New("audit actor propagation: project has no file set for source positions")
	}
	if !auditProjectHasCandidateSink(ctx.Packages, ctx.FileSet, r.sinks) {
		return nil, nil
	}

	analyzer := &auditActorAnalyzer{
		rule:           r,
		project:        ctx,
		seen:           make(map[auditStateKey]bool),
		reported:       make(map[auditFindingKey]bool),
		sourcePackages: make(map[*ssa.Package]bool),
		sourceFiles:    make(map[string]bool),
		humanRoots:     make(map[*ssa.Function]bool),
	}
	for _, pkg := range ctx.Packages {
		if pkg != nil && pkg.SSA != nil {
			analyzer.sourcePackages[pkg.SSA] = true
			for _, file := range pkg.Files {
				analyzer.sourceFiles[filepath.Clean(file.Path)] = true
			}
		}
	}
	if err := analyzer.initialize(); err != nil {
		return nil, err
	}
	if err := analyzer.run(); err != nil {
		return nil, err
	}
	if err := analyzer.addIndirectAdminZeroSinkFindings(); err != nil {
		return nil, err
	}
	sort.Slice(analyzer.violations, func(i, j int) bool {
		left, right := analyzer.violations[i], analyzer.violations[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		leftPattern, _ := left.Context["pattern"].(string)
		rightPattern, _ := right.Context["pattern"].(string)
		return leftPattern < rightPattern
	})
	return analyzer.violations, nil
}

func (a *auditActorAnalyzer) addIndirectAdminZeroSinkFindings() error {
	seen := make(map[string]bool, len(a.violations))
	for _, violation := range a.violations {
		seen[fmt.Sprintf("%s:%d", violation.File, violation.Line)] = true
	}
	for _, packageContext := range a.project.Packages {
		if packageContext == nil || packageContext.Package == nil || packageContext.Package.TypesInfo == nil {
			continue
		}
		for _, file := range packageContext.Package.Syntax {
			var scanErr error
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sinkName, isSink := a.indirectAdminZeroSinkCall(call, packageContext.Package.TypesInfo)
				if !isSink {
					return true
				}
				position := a.project.FileSet.PositionFor(call.Pos(), false)
				key := fmt.Sprintf("%s:%d", position.Filename, position.Line)
				if seen[key] {
					return true
				}
				fileContext, err := a.project.File(position.Filename)
				if err != nil {
					scanErr = fmt.Errorf("map indirect sink call position %s: %w", position, err)
					return false
				}
				violation := a.rule.CreateViolation(fileContext.Path, position.Line, "human audit action reaches "+sinkName+" without its actor")
				violation.WithColumn(position.Column)
				violation.WithCode(fileContext.GetLine(position.Line))
				violation.WithSuggestion("Forward the original audit actor and source through every synchronous wrapper")
				violation.WithContext("pattern", "actor_loss")
				violation.WithContext("sink", sinkName)
				violation.WithContext("function", "indirect sink call")
				violation.WithContext("human_action", true)
				a.violations = append(a.violations, violation)
				seen[key] = true
				return true
			})
			if scanErr != nil {
				return scanErr
			}
		}
	}
	return nil
}

func (a *auditActorAnalyzer) indirectAdminZeroSinkCall(call *ast.CallExpr, info *types.Info) (string, bool) {
	if _, known := auditCallSyntaxName(call, info); known {
		return "", false
	}
	callSignature, ok := auditCallableSignature(info.TypeOf(call.Fun))
	if !ok {
		return "", false
	}
	sinkName, actorIndex, sourceIndex, isSink := a.auditSinkRolesForSignature(callSignature)
	if !isSink {
		return "", false
	}
	if actorIndex >= len(call.Args) || sourceIndex >= len(call.Args) {
		return "", false
	}
	actorValue := info.Types[call.Args[actorIndex]].Value
	sourceValue := info.Types[call.Args[sourceIndex]].Value
	return sinkName, auditConstantIsZeroOrNil(actorValue) && auditConstantIsAdminSource(sourceValue)
}

func (a *auditActorAnalyzer) auditSinkRolesForSignature(signature *types.Signature) (string, int, int, bool) {
	for _, packageContext := range a.project.Packages {
		if packageContext == nil || packageContext.Package == nil || packageContext.Package.TypesInfo == nil {
			continue
		}
		for _, file := range packageContext.Package.Syntax {
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || !a.rule.sinks[function.Name.Name] {
					continue
				}
				object, ok := packageContext.Package.TypesInfo.Defs[function.Name].(*types.Func)
				if !ok {
					continue
				}
				sinkSignature, ok := auditCallableSignature(object.Type())
				if ok && types.Identical(signature, sinkSignature) {
					actorIndex, sourceIndex, inScope := auditSignatureRoles(sinkSignature)
					return function.Name.Name, actorIndex, sourceIndex, inScope
				}
			}
		}
	}
	return "", -1, -1, false
}

func auditSignatureRoles(signature *types.Signature) (actor, source int, ok bool) {
	actor, source = -1, -1
	for i := 0; i < signature.Params().Len(); i++ {
		parameter := signature.Params().At(i)
		if auditActorParameterName(parameter.Name()) && auditActorRoleType(parameter.Type()) {
			if actor >= 0 {
				return -1, -1, false
			}
			actor = i
		}
		if auditSourceParameterNames[parameter.Name()] && auditSourceRoleType(parameter.Type()) {
			if source >= 0 {
				return -1, -1, false
			}
			source = i
		}
	}
	return actor, source, actor >= 0 && source >= 0
}

func auditConstantIsZeroOrNil(value constant.Value) bool {
	return value != nil && value.Kind() == constant.Int && constant.Sign(value) == 0
}

func auditConstantIsAdminSource(value constant.Value) bool {
	return value != nil && value.Kind() == constant.String && strings.HasPrefix(constant.StringVal(value), "admin")
}

// auditProjectHasCandidateSink is a cheap syntax scan that avoids constructing
// the CHA call index for projects with no call that can lead to a finding. It
// deliberately treats every status write as a candidate: the sibling audit
// and actor checks happen later, and may reject it. It scans only source files
// in the project context; function-value calls remain candidates when their
// signature could reach a named sink through CHA's address-taken edges.
func auditProjectHasCandidateSink(packages []*core.GoPackageContext, fileSet *token.FileSet, sinks map[string]bool) bool {
	candidateSignatures, safe := auditProjectCandidateSignatures(packages, fileSet, sinks)
	if !safe {
		return true
	}
	for _, packageContext := range packages {
		if auditPackageHasCandidateSink(packageContext, fileSet, sinks, candidateSignatures) {
			return true
		}
	}
	return false
}

func auditProjectCandidateSignatures(packages []*core.GoPackageContext, fileSet *token.FileSet, sinks map[string]bool) ([]*types.Signature, bool) {
	var signatures []*types.Signature
	for _, packageContext := range packages {
		if packageContext == nil || packageContext.Package == nil || len(packageContext.Files) == 0 {
			continue
		}
		pkg := packageContext.Package
		if pkg.TypesInfo == nil {
			return nil, false
		}
		sourceFiles := auditSourceFileSet(packageContext.Files)
		for _, file := range pkg.Syntax {
			position := fileSet.PositionFor(file.Pos(), false)
			if !position.IsValid() {
				return nil, false
			}
			if !sourceFiles[filepath.Clean(position.Filename)] {
				continue
			}
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || !auditCandidateFunctionName(function.Name.Name, sinks) {
					continue
				}
				object, ok := pkg.TypesInfo.Defs[function.Name].(*types.Func)
				if !ok {
					return nil, false
				}
				signature, ok := auditCallableSignature(object.Type())
				if !ok {
					return nil, false
				}
				signatures = append(signatures, signature)
			}
		}
	}
	return signatures, true
}

func auditPackageHasCandidateSink(packageContext *core.GoPackageContext, fileSet *token.FileSet, sinks map[string]bool, candidateSignatures []*types.Signature) bool {
	if packageContext == nil || packageContext.Package == nil || len(packageContext.Files) == 0 {
		return false
	}
	pkg := packageContext.Package
	if pkg.TypesInfo == nil {
		return true
	}
	sourceFiles := auditSourceFileSet(packageContext.Files)
	for _, file := range pkg.Syntax {
		position := fileSet.PositionFor(file.Pos(), false)
		if !position.IsValid() {
			return true
		}
		if !sourceFiles[filepath.Clean(position.Filename)] {
			continue
		}
		candidate := false
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				selection := pkg.TypesInfo.Selections[selector]
				if selection != nil && selection.Kind() == types.MethodExpr && auditCandidateFunctionName(selection.Obj().Name(), sinks) {
					candidate = true
					return false
				}
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name, resolved := auditCallSyntaxName(call, pkg.TypesInfo)
			if resolved {
				if auditCandidateFunctionName(name, sinks) {
					candidate = true
					return false
				}
				return true
			}
			signature, ok := auditCallableSignature(pkg.TypesInfo.TypeOf(call.Fun))
			if !ok {
				if len(candidateSignatures) == 0 {
					return true
				}
				candidate = true
				return false
			}
			for _, possible := range candidateSignatures {
				if types.Identical(signature, possible) {
					candidate = true
					return false
				}
			}
			return true
		})
		if candidate {
			return true
		}
	}
	return false
}

func auditSourceFileSet(files []*core.FileContext) map[string]bool {
	result := make(map[string]bool, len(files))
	for _, file := range files {
		if file != nil {
			result[filepath.Clean(file.Path)] = true
		}
	}
	return result
}

func auditCandidateFunctionName(name string, sinks map[string]bool) bool {
	return sinks[name] || auditWriteCall(strings.ToLower(name)) || auditStatusWriteName(name)
}

func auditCallableSignature(typ types.Type) (*types.Signature, bool) {
	if typ == nil {
		return nil, false
	}
	if _, isTypeParameter := typ.(*types.TypeParam); isTypeParameter {
		return nil, false
	}
	signature, ok := types.Unalias(typ).Underlying().(*types.Signature)
	if !ok {
		return nil, false
	}
	if signature.Recv() == nil {
		return signature, true
	}
	var typeParameters []*types.TypeParam
	if list := signature.TypeParams(); list != nil {
		typeParameters = make([]*types.TypeParam, list.Len())
		for i := range typeParameters {
			typeParameters[i] = list.At(i)
		}
	}
	return types.NewSignatureType(nil, nil, typeParameters, signature.Params(), signature.Results(), signature.Variadic()), true
}

func auditCallSyntaxName(call *ast.CallExpr, info *types.Info) (string, bool) {
	if typeAndValue, ok := info.Types[call.Fun]; ok && typeAndValue.IsType() {
		// A conversion is a type expression, not an indirect function call.
		return "", true
	}
	if _, isFunctionLiteral := call.Fun.(*ast.FuncLit); isFunctionLiteral {
		// Calls inside the literal are visited independently; invoking the
		// literal itself cannot dispatch to a named sink.
		return "", true
	}
	switch callee := typeutil.Callee(info, call).(type) {
	case *types.Func:
		return callee.Name(), true
	case *types.Builtin:
		return callee.Name(), true
	default:
		// The caller checks function values against candidate signatures.
		return "", false
	}
}

func auditStatusWriteName(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "status") && slices.ContainsFunc(
		[]string{"update", "set", "transition", "change", "move"},
		func(verb string) bool { return strings.HasPrefix(name, verb) },
	)
}

// bitsPerTaintWord is how many values one word of the taint bitset holds.
const bitsPerTaintWord = 64

type auditTaintBits []uint64

func newAuditTaintBits(size int) auditTaintBits {
	return make(auditTaintBits, (size+bitsPerTaintWord-1)/bitsPerTaintWord)
}

func (bits auditTaintBits) clone() auditTaintBits {
	return append(auditTaintBits(nil), bits...)
}

func (bits auditTaintBits) set(index int) {
	bits[index/64] |= uint64(1) << uint(index%64)
}

func (bits auditTaintBits) has(index int) bool {
	return index >= 0 && index/64 < len(bits) && bits[index/64]&(uint64(1)<<uint(index%64)) != 0
}

func (bits auditTaintBits) any() bool {
	for _, word := range bits {
		if word != 0 {
			return true
		}
	}
	return false
}

func (bits auditTaintBits) anyBefore(limit int) bool {
	for index := range limit {
		if bits.has(index) {
			return true
		}
	}
	return false
}

func (bits auditTaintBits) key() string {
	var result strings.Builder
	for _, word := range bits {
		result.WriteString(strconv.FormatUint(word, 16))
		result.WriteByte('/')
	}
	return result.String()
}

type auditState struct {
	function *ssa.Function
	actor    auditTaintBits
	source   auditTaintBits
	human    bool
}

type auditStateKey struct {
	function *ssa.Function
	actor    string
	source   string
	human    bool
}

type auditFindingKey struct {
	file    string
	line    int
	column  int
	sink    string
	pattern string
}

type auditActorAnalyzer struct {
	rule                      *AuditActorPropagationRule
	project                   *core.GoProjectContext
	targets                   map[ssa.CallInstruction][]*ssa.Function
	callSites                 map[*ssa.Function][]auditCallSite
	sourcePackages            map[*ssa.Package]bool
	sourceFiles               map[string]bool
	sources                   map[*ssa.Function]bool
	humanRoots                map[*ssa.Function]bool
	worklist                  []auditState
	seen                      map[auditStateKey]bool
	reported                  map[auditFindingKey]bool
	violations                []*core.Violation
	statusWithoutSiblingAudit map[ssa.CallInstruction]bool
}

// auditCallIndexKey caches the call index once per module load: the SSA
// functions, the call graph and the call targets do not depend on which files
// the run analyzes.
type auditCallIndexKey struct{}

// auditCallIndex is the analyzed-root independent part of the analysis: every
// SSA function sorted by name, the file declaring each one, the targets of
// each call site with the reverse view, and the caller-callee edges of the
// call graph between distinct functions.
type auditCallIndex struct {
	functions []*ssa.Function
	files     map[*ssa.Function]string
	targets   map[ssa.CallInstruction][]*ssa.Function
	callSites map[*ssa.Function][]auditCallSite
	edges     []auditCallEdge
}

// auditCallSite is one call that may reach a target, in caller order.
type auditCallSite struct {
	caller *ssa.Function
	call   ssa.CallInstruction
}

type auditCallEdge struct {
	caller *ssa.Function
	callee *ssa.Function
}

func buildAuditCallIndex(program *ssa.Program, fset *token.FileSet) *auditCallIndex {
	allFunctions := ssautil.AllFunctions(program)
	index := &auditCallIndex{
		functions: make([]*ssa.Function, 0, len(allFunctions)),
		files:     make(map[*ssa.Function]string),
		targets:   make(map[ssa.CallInstruction][]*ssa.Function),
		callSites: make(map[*ssa.Function][]auditCallSite),
	}
	for function := range allFunctions {
		index.functions = append(index.functions, function)
		if function.Syntax() == nil {
			continue
		}
		if position := fset.PositionFor(function.Syntax().Pos(), false); position.IsValid() {
			index.files[function] = filepath.Clean(position.Filename)
		}
	}
	names := make(auditFunctionNames, len(index.functions))
	names.sort(index.functions)

	graph := cha.CallGraph(program)
	for _, node := range graph.Nodes {
		if node == nil {
			continue
		}
		for _, edge := range node.Out {
			if edge == nil || edge.Site == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			index.addTarget(edge.Site, edge.Callee.Func)
			if edge.Caller != nil && edge.Caller.Func != nil && edge.Caller.Func != edge.Callee.Func {
				index.edges = append(index.edges, auditCallEdge{caller: edge.Caller.Func, callee: edge.Callee.Func})
			}
		}
	}
	for _, function := range index.functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, ok := instruction.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if static := call.Common().StaticCallee(); static != nil {
					index.addTarget(call, static)
				}
				for _, closure := range auditClosureFunctions(call.Common().Value, make(map[ssa.Value]bool)) {
					index.addTarget(call, closure)
				}
			}
		}
	}
	for _, targets := range index.targets {
		names.sort(targets)
	}
	for _, function := range index.functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, ok := instruction.(ssa.CallInstruction)
				if !ok {
					continue
				}
				for _, target := range index.targets[call] {
					index.callSites[target] = append(index.callSites[target], auditCallSite{caller: function, call: call})
				}
			}
		}
	}
	return index
}

func auditClosureFunctions(value ssa.Value, visited map[ssa.Value]bool) []*ssa.Function {
	if value == nil || visited[value] {
		return nil
	}
	visited[value] = true
	switch current := value.(type) {
	case *ssa.MakeClosure:
		if function, ok := current.Fn.(*ssa.Function); ok {
			return []*ssa.Function{function}
		}
	case *ssa.Phi:
		var functions []*ssa.Function
		for _, edge := range current.Edges {
			functions = append(functions, auditClosureFunctions(edge, visited)...)
		}
		return functions
	case *ssa.ChangeType:
		return auditClosureFunctions(current.X, visited)
	case *ssa.ChangeInterface:
		return auditClosureFunctions(current.X, visited)
	case *ssa.Convert:
		return auditClosureFunctions(current.X, visited)
	case *ssa.MakeInterface:
		return auditClosureFunctions(current.X, visited)
	case *ssa.UnOp:
		return auditStoredClosureFunctions(current.X, visited)
	}
	return nil
}

func auditStoredClosureFunctions(address ssa.Value, visited map[ssa.Value]bool) []*ssa.Function {
	if address == nil || address.Referrers() == nil {
		return nil
	}
	var functions []*ssa.Function
	for _, reference := range *address.Referrers() {
		store, ok := reference.(*ssa.Store)
		if ok && store.Addr == address {
			functions = append(functions, auditClosureFunctions(store.Val, visited)...)
		}
	}
	return functions
}

func (index *auditCallIndex) addTarget(call ssa.CallInstruction, target *ssa.Function) {
	if slices.Contains(index.targets[call], target) {
		return
	}
	index.targets[call] = append(index.targets[call], target)
}

func (a *auditActorAnalyzer) initialize() error {
	index, err := core.SharedLoad(a.project, auditCallIndexKey{}, func() (*auditCallIndex, error) {
		return buildAuditCallIndex(a.project.Program, a.project.FileSet), nil
	})
	if err != nil {
		return err
	}
	a.targets = auditTargetsWithFunctionValues(index, a.rule.sinks)
	a.callSites = index.callSites
	a.sources = make(map[*ssa.Function]bool)
	for _, function := range index.functions {
		if a.sourcePackages[function.Package()] && a.sourceFiles[index.files[function]] {
			a.sources[function] = true
		}
	}
	a.statusWithoutSiblingAudit = auditStatusCallsWithoutSiblingAudit(index, a.sources, a.hasHumanRoot)
	sourceIncoming := make(map[*ssa.Function]bool)
	for _, edge := range index.edges {
		if a.isSourceFunction(edge.caller) && a.isSourceFunction(edge.callee) {
			sourceIncoming[edge.callee] = true
		}
	}
	for _, function := range index.functions {
		if a.isSourceFunction(function) {
			a.enqueue(auditState{
				function: function,
				actor:    newAuditTaintBits(auditFunctionTaintSize(function)),
				source:   newAuditTaintBits(auditFunctionTaintSize(function)),
			})
			if !sourceIncoming[function] || auditExportedFunction(function) {
				a.enqueue(a.rootState(function))
			}
		}
	}
	for _, function := range index.functions {
		if a.isSourceFunction(function) || function.Syntax() != nil || len(function.Blocks) == 0 {
			continue
		}
		for _, site := range index.callSites[function] {
			if !a.isSourceFunction(site.caller) {
				continue
			}
			caller := a.rootState(site.caller)
			children, err := a.childStates(caller, a.hasHumanRoot(site.caller), site.call, function)
			if err != nil {
				return err
			}
			for _, child := range children {
				child.human = child.human || a.auditChildHasAdminZeroActor(site.call, function)
				a.enqueue(child)
				if err := a.reportSyntheticActorLoss(child, site.call); err != nil {
					return err
				}
			}
		}
	}
	return a.validateSourceSinkCalls(index)
}

// auditTargetsWithFunctionValues resolves indirect calls whose function value
// has a sink signature, including values stored in struct fields. SSA's CHA
// graph does not always connect these calls to the method value's origin.
func auditTargetsWithFunctionValues(index *auditCallIndex, sinks map[string]bool) map[ssa.CallInstruction][]*ssa.Function {
	targets := make(map[ssa.CallInstruction][]*ssa.Function, len(index.targets))
	for call, callees := range index.targets {
		targets[call] = append([]*ssa.Function(nil), callees...)
	}
	var sinkFunctions []*ssa.Function
	for _, function := range index.functions {
		if sinks[function.Name()] && function.Object() != nil {
			if _, ok := auditRoles(function); ok {
				sinkFunctions = append(sinkFunctions, function)
			}
		}
	}
	for _, function := range index.functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, ok := instruction.(ssa.CallInstruction)
				if !ok || call.Common().StaticCallee() != nil {
					continue
				}
				callSignature := call.Common().Signature()
				addMatchingAuditSinks(targets, call, callSignature, sinkFunctions)
			}
		}
	}
	return targets
}

func addMatchingAuditSinks(targets map[ssa.CallInstruction][]*ssa.Function, call ssa.CallInstruction, callSignature *types.Signature, sinks []*ssa.Function) {
	for _, sink := range sinks {
		sinkSignature, _ := auditCallableSignature(sink.Object().Type())
		if types.Identical(callSignature, sinkSignature) && !slices.Contains(targets[call], sink) {
			targets[call] = append(targets[call], sink)
		}
	}
}

func (a *auditActorAnalyzer) reportSyntheticActorLoss(state auditState, sourceCall ssa.CallInstruction) error {
	if !state.human || state.function == nil || state.function.Syntax() != nil {
		return nil
	}
	adminZeroActor := a.auditChildHasAdminZeroActor(sourceCall, state.function)
	for _, block := range state.function.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, target := range a.targets[call] {
				if !a.rule.sinks[target.Name()] || !a.isSourceFunction(target) {
					continue
				}
				roles, inScope := auditRoles(target)
				actuals := auditCallActuals(call.Common())
				if !inScope || roles.actor >= len(actuals) {
					continue
				}
				actor := actuals[roles.actor]
				if !adminZeroActor && auditValueDepends(actor, state.function, state.actor, auditTaintActor, make(map[ssa.Value]bool)) && !auditLiteralZeroOrNil(actor) {
					continue
				}
				return a.report(state, true, sourceCall, target, "actor_loss", "human audit action reaches "+target.Name()+" without its actor")
			}
		}
	}
	return nil
}

// auditStatusCallsWithoutSiblingAudit finds status writes that share a
// repository operation and receiver type with a method that also writes an
// audit or history record. It reports only the sibling method that omits that
// write. Nested transaction callbacks are attributed to their enclosing method.
// humanRoot is auditFunctionHasHumanRoot, memoized by the caller.
func auditStatusCallsWithoutSiblingAudit(index *auditCallIndex, sourceFunctions map[*ssa.Function]bool, humanRoot func(*ssa.Function) bool) map[ssa.CallInstruction]bool {
	transactionHelpers := make(map[*ssa.Function]bool)
	for _, function := range index.functions {
		root := auditFunctionRoot(function)
		if function == root || !auditTransactionClosure(function, index) || root.Signature == nil || root.Signature.Recv() == nil {
			continue
		}
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, ok := instruction.(ssa.CallInstruction)
				if !ok {
					continue
				}
				markTransactionHelpers(transactionHelpers, index.targets[call], root.Signature.Recv().Type())
			}
		}
	}
	nested := auditNestedFunctions(index.functions)
	methods := make(map[*ssa.Function]*auditMethodCalls)
	for _, function := range index.functions {
		root := auditFunctionRoot(function)
		if !sourceFunctions[root] || transactionHelpers[root] || root.Signature == nil || root.Signature.Recv() == nil {
			continue
		}
		if methods[root] == nil {
			methods[root] = &auditMethodCalls{
				function: root,
				status:   make(map[string][]ssa.CallInstruction),
				actor:    auditMethodHasActor(root, nested[root], humanRoot),
			}
		}
		collectAuditMethodCalls(methods[root], function, root, index)
	}

	auditedOperations := make(map[string]bool)
	for _, method := range methods {
		if !method.actor || !method.audits {
			continue
		}
		for key := range method.status {
			auditedOperations[key] = true
		}
	}
	missing := make(map[ssa.CallInstruction]bool)
	for _, method := range methods {
		if method.audits || len(method.status) == 0 {
			continue
		}
		for key, calls := range method.status {
			if !auditedOperations[key] {
				continue
			}
			for _, call := range calls {
				missing[call] = true
			}
		}
	}
	return missing
}

func markTransactionHelpers(helpers map[*ssa.Function]bool, targets []*ssa.Function, receiver types.Type) {
	for _, target := range targets {
		if target != nil && target.Signature != nil && target.Signature.Recv() != nil &&
			types.Identical(target.Signature.Recv().Type(), receiver) {
			helpers[target] = true
		}
	}
}

// auditNestedFunctions returns the closures of each function among functions,
// nested ones included, gathered in one pass: auditMethodHasActor looks at
// the closures of every method, and a pass over all functions per method was
// quadratic.
func auditNestedFunctions(functions []*ssa.Function) map[*ssa.Function][]*ssa.Function {
	nested := make(map[*ssa.Function][]*ssa.Function)
	for _, function := range functions {
		if root := auditFunctionRoot(function); function != root {
			nested[root] = append(nested[root], function)
		}
	}
	return nested
}

// auditMethodHasActor reports a method that has an actor itself or in one of
// its closures, nested.
func auditMethodHasActor(root *ssa.Function, nested []*ssa.Function, humanRoot func(*ssa.Function) bool) bool {
	if auditActorParameter(root) || humanRoot(root) {
		return true
	}
	return slices.ContainsFunc(nested, humanRoot)
}

type auditMethodCalls struct {
	function *ssa.Function
	status   map[string][]ssa.CallInstruction
	audits   bool
	actor    bool
}

func auditFunctionRoot(function *ssa.Function) *ssa.Function {
	for function.Parent() != nil {
		function = function.Parent()
	}
	return function
}

func collectAuditMethodCalls(calls *auditMethodCalls, function, root *ssa.Function, index *auditCallIndex) {
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, target := range index.targets[call] {
				collectAuditCallTarget(calls, call, target, root)
				if function != root && auditTransactionClosure(function, index) && target.Signature != nil && target.Signature.Recv() != nil &&
					types.Identical(target.Signature.Recv().Type(), root.Signature.Recv().Type()) {
					collectAuditHelperStatusCalls(calls, target, root, index)
				}
			}
		}
	}
}

func auditTransactionClosure(function *ssa.Function, index *auditCallIndex) bool {
	root := auditFunctionRoot(function)
	for _, block := range root.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(ssa.CallInstruction)
			if !ok || !auditCallPassesClosure(call.Common(), function) {
				continue
			}
			for _, target := range index.targets[call] {
				name := strings.ToLower(target.Name())
				if strings.Contains(name, "tx") || strings.Contains(name, "transaction") {
					return true
				}
			}
		}
	}
	return false
}

func auditCallPassesClosure(common *ssa.CallCommon, function *ssa.Function) bool {
	if len(auditClosureBindings(common.Value, function, make(map[ssa.Value]bool))) != 0 {
		return true
	}
	for _, argument := range common.Args {
		if len(auditClosureBindings(argument, function, make(map[ssa.Value]bool))) != 0 {
			return true
		}
	}
	return false
}

// collectAuditHelperStatusCalls attributes a receiver method's direct status
// writes to the enclosing method when that helper is called by its transaction
// closure. Audit evidence remains scoped to the enclosing method and closure.
func collectAuditHelperStatusCalls(calls *auditMethodCalls, helper, root *ssa.Function, index *auditCallIndex) {
	for _, block := range helper.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, target := range index.targets[call] {
				if auditStatusWriteCall(target, root) {
					collectAuditCallTarget(calls, call, target, root)
				}
			}
		}
	}
}

func collectAuditCallTarget(calls *auditMethodCalls, call ssa.CallInstruction, target, root *ssa.Function) {
	funcName := strings.ToLower(target.Name())
	if auditWriteCall(funcName) {
		calls.audits = true
	}
	if !auditStatusWriteCall(target, root) {
		return
	}
	key := types.TypeString(calls.function.Signature.Recv().Type(), nil) + ":" + auditStatusCallKey(target)
	calls.status[key] = append(calls.status[key], call)
}

func auditStatusWriteCall(target, root *ssa.Function) bool {
	if target == nil || target.Signature == nil || target.Signature.Recv() == nil {
		return false
	}
	if !auditStatusWriteName(target.Name()) {
		return false
	}
	if root == nil || root.Signature == nil || root.Signature.Recv() == nil {
		return false
	}
	return !types.Identical(target.Signature.Recv().Type(), root.Signature.Recv().Type())
}

func auditWriteCall(name string) bool {
	if !strings.Contains(name, "audit") && !strings.Contains(name, "history") {
		return false
	}
	verbs := []string{"record", "insert", "create", "add", "write", "save", "log", "append"}
	return slices.ContainsFunc(verbs, func(verb string) bool { return strings.HasPrefix(name, verb) })
}

// auditActorParameter reports a function with a parameter named for an actor.
func auditActorParameter(function *ssa.Function) bool {
	for _, parameter := range function.Params {
		if auditActorParameterName(parameter.Name()) {
			return true
		}
	}
	return false
}

func auditActorParameterName(name string) bool {
	if auditActorParameterNames[name] {
		return true
	}
	name = strings.ToLower(strings.ReplaceAll(name, "_", ""))
	if !strings.HasSuffix(name, "id") {
		return false
	}
	name = strings.TrimSuffix(name, "id")
	return strings.HasPrefix(name, "admin") || strings.HasPrefix(name, "actor") ||
		strings.HasPrefix(name, "operator") || strings.HasPrefix(name, "staff") || strings.HasPrefix(name, "user")
}

func auditStatusCallKey(function *ssa.Function) string {
	name := strings.ToLower(function.Name())
	// Strip execution modifiers so equivalent writes share an operation key.
	for _, modifier := range []string{"protected", "conditional", "locked", "withtx", "unsafe", "tx"} {
		name = strings.TrimSuffix(name, modifier)
	}
	receiver := ""
	if function.Signature != nil && function.Signature.Recv() != nil {
		receiver = types.TypeString(function.Signature.Recv().Type(), nil)
	}
	return receiver + "." + name
}

// auditFunctionNames holds the full names of functions, which order them for
// a stable walk. A name is built once per function: ssa.Function.String
// formats the whole qualified signature, and the call index sorts every
// function and then the targets of every call.
type auditFunctionNames map[*ssa.Function]string

// sort orders functions by their full name.
func (names auditFunctionNames) sort(functions []*ssa.Function) {
	if len(functions) < 2 {
		return
	}
	for _, function := range functions {
		if _, ok := names[function]; !ok {
			names[function] = function.String()
		}
	}
	sort.Slice(functions, func(i, j int) bool { return names[functions[i]] < names[functions[j]] })
}

func auditExportedFunction(function *ssa.Function) bool {
	object := function.Object()
	return object != nil && object.Exported()
}

// isSourceFunction reports whether the function is declared in an analyzed
// file of a loaded package.
func (a *auditActorAnalyzer) isSourceFunction(function *ssa.Function) bool {
	if function == nil {
		return false
	}
	if a.sources[function] {
		return true
	}
	if function.Syntax() == nil || a.project == nil || a.project.FileSet == nil {
		return false
	}
	position := a.project.FileSet.PositionFor(function.Syntax().Pos(), false)
	return position.IsValid() && a.sourceFiles[filepath.Clean(position.Filename)]
}

// validateSourceSinkCalls checks every call that may reach a sink declared in
// an analyzed file, from anywhere in the module.
func (a *auditActorAnalyzer) validateSourceSinkCalls(index *auditCallIndex) error {
	for _, target := range index.functions {
		if !a.rule.sinks[target.Name()] || !a.isSourceFunction(target) {
			continue
		}
		roles, inScope := auditRoles(target)
		if !inScope {
			continue
		}
		for _, site := range index.callSites[target] {
			actuals := auditCallActuals(site.call.Common())
			if len(actuals) != len(target.Params) || roles.actor >= len(actuals) || roles.source >= len(actuals) {
				return fmt.Errorf("malformed audit sink call to %s: got %d actuals for %d formal parameters", target, len(actuals), len(target.Params))
			}
			if _, _, err := a.sourcePositionForCall(site.call.Pos(), site.caller, target); err != nil {
				return fmt.Errorf("validate source sink call to %s from %s: %w", target, site.caller, err)
			}
		}
	}
	return nil
}

func (a *auditActorAnalyzer) rootState(function *ssa.Function) auditState {
	size := auditFunctionTaintSize(function)
	state := auditState{
		function: function,
		actor:    newAuditTaintBits(size),
		source:   newAuditTaintBits(size),
	}
	for index, parameter := range function.Params {
		if auditActorParameterName(parameter.Name()) {
			state.actor.set(index)
			state.human = true
		}
		if auditSourceParameterNames[parameter.Name()] {
			state.source.set(index)
		}
	}
	return state
}

func auditFunctionTaintSize(function *ssa.Function) int {
	return len(function.Params) + len(function.FreeVars)
}

func (a *auditActorAnalyzer) enqueue(state auditState) {
	key := auditStateKey{
		function: state.function,
		actor:    state.actor.key(),
		source:   state.source.key(),
		human:    state.human,
	}
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	a.worklist = append(a.worklist, state)
}

func (a *auditActorAnalyzer) run() error {
	for len(a.worklist) > 0 {
		state := a.worklist[0]
		a.worklist = a.worklist[1:]
		if err := a.analyzeFunction(state); err != nil {
			return err
		}
	}
	return nil
}

func (a *auditActorAnalyzer) analyzeFunction(state auditState) error {
	localHuman := state.human || a.hasHumanRoot(state.function)
	root := auditFunctionRoot(state.function)
	for _, block := range state.function.Blocks {
		for _, instruction := range block.Instrs {
			call, ok := instruction.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, target := range a.targets[call] {
				if err := a.analyzeCallTarget(state, localHuman, root, call, target); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (a *auditActorAnalyzer) analyzeCallTarget(state auditState, localHuman bool, root *ssa.Function, call ssa.CallInstruction, target *ssa.Function) error {
	actorAvailable := localHuman || auditActorParameter(root) || a.hasHumanRoot(root)
	if a.statusWithoutSiblingAudit[call] && a.isSourceFunction(state.function) && actorAvailable && !a.statusCallPassesActor(state, call) {
		if err := a.report(state, localHuman, call, target, "status_without_sibling_audit", "status change omits the audit write present in a sibling method"); err != nil {
			return err
		}
	}
	if a.rule.sinks[target.Name()] && a.isSourceFunction(target) {
		if err := a.inspectSink(state, localHuman, call, target); err != nil {
			return err
		}
		if len(auditCallActuals(call.Common())) != len(target.Params) {
			return nil
		}
	}
	children, err := a.childStates(state, localHuman, call, target)
	if err != nil {
		return err
	}
	for _, child := range children {
		a.enqueue(child)
	}
	return nil
}

func (a *auditActorAnalyzer) statusCallPassesActor(state auditState, call ssa.CallInstruction) bool {
	actuals := auditCallActuals(call.Common())
	rootActor := a.rootState(state.function).actor
	for _, actual := range actuals {
		if auditValueDepends(actual, state.function, state.actor, auditTaintActor, make(map[ssa.Value]bool)) ||
			auditValueDepends(actual, state.function, rootActor, auditTaintActor, make(map[ssa.Value]bool)) {
			return true
		}
	}
	return false
}

func (a *auditActorAnalyzer) childStates(
	caller auditState,
	localHuman bool,
	call ssa.CallInstruction,
	target *ssa.Function,
) ([]auditState, error) {
	if target == nil || len(target.Blocks) == 0 {
		return []auditState{}, nil
	}
	actuals := auditCallActuals(call.Common())
	if len(actuals) != len(target.Params) {
		if a.isSourceFunction(target) {
			return nil, fmt.Errorf("map call to %s: got %d actuals for %d formal parameters", target, len(actuals), len(target.Params))
		}
		return []auditState{}, nil
	}

	base := auditState{
		function: target,
		actor:    newAuditTaintBits(auditFunctionTaintSize(target)),
		source:   newAuditTaintBits(auditFunctionTaintSize(target)),
	}
	for index, actual := range actuals {
		if auditValueDepends(actual, caller.function, caller.actor, auditTaintActor, make(map[ssa.Value]bool)) {
			base.actor.set(index)
		}
		if auditValueDepends(actual, caller.function, caller.source, auditTaintSource, make(map[ssa.Value]bool)) {
			base.source.set(index)
		}
	}
	base.human = auditChildHuman(call, localHuman, base.actor, len(target.Params))
	base.human = base.human || a.auditChildHasAdminZeroActor(call, target)

	if len(target.FreeVars) == 0 {
		return []auditState{base}, nil
	}
	bindings := auditClosureBindings(call.Common().Value, target, make(map[ssa.Value]bool))
	if len(bindings) == 0 && strings.HasSuffix(target.Name(), "$bound") && len(target.FreeVars) == 1 {
		bindings = [][]ssa.Value{{nil}}
	}
	if len(bindings) == 0 {
		return []auditState{}, nil
	}
	children := make([]auditState, 0, len(bindings))
	for _, closureBindings := range bindings {
		if len(closureBindings) != len(target.FreeVars) {
			return nil, fmt.Errorf("map closure call to %s: got %d bindings for %d free variables", target, len(closureBindings), len(target.FreeVars))
		}
		child := base
		child.actor = base.actor.clone()
		child.source = base.source.clone()
		for index, binding := range closureBindings {
			bit := len(target.Params) + index
			if auditValueDepends(binding, caller.function, caller.actor, auditTaintActor, make(map[ssa.Value]bool)) {
				child.actor.set(bit)
			}
			if auditValueDepends(binding, caller.function, caller.source, auditTaintSource, make(map[ssa.Value]bool)) {
				child.source.set(bit)
			}
		}
		child.human = base.human || auditChildHuman(call, localHuman, child.actor, len(target.Params))
		children = append(children, child)
	}
	return children, nil
}

func auditChildHuman(call ssa.CallInstruction, localHuman bool, actor auditTaintBits, formalCount int) bool {
	switch call.(type) {
	case *ssa.Go, *ssa.Defer:
		return actor.anyBefore(formalCount)
	default:
		return localHuman || actor.any()
	}
}

func (a *auditActorAnalyzer) auditChildHasAdminZeroActor(call ssa.CallInstruction, target *ssa.Function) bool {
	actuals := auditCallActuals(call.Common())
	if strings.HasSuffix(target.Name(), "$thunk") || strings.HasSuffix(target.Name(), "$bound") {
		hasAdminSource, hasZeroActor := false, false
		for _, actual := range actuals {
			hasAdminSource = hasAdminSource || auditAdminLiteral(actual)
			if actual != nil && actual.Type() != nil && auditActorRoleType(actual.Type()) {
				hasZeroActor = hasZeroActor || auditLiteralZeroOrNil(actual)
			}
		}
		if hasAdminSource && hasZeroActor {
			return true
		}
	}
	roles, ok := auditRoles(target)
	if ok && roles.actor < len(actuals) && roles.source < len(actuals) &&
		auditLiteralZeroOrNil(actuals[roles.actor]) && auditAdminLiteral(actuals[roles.source]) {
		return true
	}
	for _, block := range target.Blocks {
		for _, instruction := range block.Instrs {
			innerCall, ok := instruction.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, sink := range a.targets[innerCall] {
				sinkRoles, inScope := auditRoles(sink)
				if !inScope {
					continue
				}
				innerActuals := auditCallActuals(innerCall.Common())
				if sinkRoles.actor >= len(innerActuals) || sinkRoles.source >= len(innerActuals) {
					continue
				}
				actorIndex, actorOK := auditFunctionParameterIndex(innerActuals[sinkRoles.actor], target)
				sourceIndex, sourceOK := auditFunctionParameterIndex(innerActuals[sinkRoles.source], target)
				if actorOK && sourceOK && actorIndex < len(actuals) && sourceIndex < len(actuals) &&
					auditLiteralZeroOrNil(actuals[actorIndex]) && auditAdminLiteral(actuals[sourceIndex]) {
					return true
				}
			}
		}
	}
	return false
}

func auditFunctionParameterIndex(value ssa.Value, function *ssa.Function) (int, bool) {
	parameter, ok := value.(*ssa.Parameter)
	if !ok || parameter.Parent() != function {
		return 0, false
	}
	for index, candidate := range function.Params {
		if candidate == parameter {
			return index, true
		}
	}
	return 0, false
}

func auditCallActuals(common *ssa.CallCommon) []ssa.Value {
	if common.IsInvoke() {
		actuals := make([]ssa.Value, 0, len(common.Args)+1)
		actuals = append(actuals, common.Value)
		return append(actuals, common.Args...)
	}
	return common.Args
}

func auditClosureBindings(value ssa.Value, target *ssa.Function, visited map[ssa.Value]bool) [][]ssa.Value {
	if value == nil || visited[value] {
		return nil
	}
	visited[value] = true
	switch current := value.(type) {
	case *ssa.MakeClosure:
		if current.Fn == target {
			return [][]ssa.Value{current.Bindings}
		}
	case *ssa.Phi:
		var bindings [][]ssa.Value
		for _, edge := range current.Edges {
			bindings = append(bindings, auditClosureBindings(edge, target, visited)...)
		}
		return bindings
	case *ssa.ChangeType:
		return auditClosureBindings(current.X, target, visited)
	case *ssa.ChangeInterface:
		return auditClosureBindings(current.X, target, visited)
	case *ssa.Convert:
		return auditClosureBindings(current.X, target, visited)
	case *ssa.MakeInterface:
		return auditClosureBindings(current.X, target, visited)
	case *ssa.UnOp:
		return auditStoredClosureBindings(current.X, target, visited)
	}
	return nil
}

func auditStoredClosureBindings(address ssa.Value, target *ssa.Function, visited map[ssa.Value]bool) [][]ssa.Value {
	if address == nil || address.Referrers() == nil {
		return nil
	}
	var bindings [][]ssa.Value
	for _, reference := range *address.Referrers() {
		store, ok := reference.(*ssa.Store)
		if ok && store.Addr == address {
			bindings = append(bindings, auditClosureBindings(store.Val, target, visited)...)
		}
	}
	return bindings
}

type auditSinkRoles struct {
	actor  int
	source int
}

// auditRoles finds the actor and source parameters of a function named like a
// sink. Only a function with exactly one integer actor parameter and exactly
// one string source parameter is an audit sink; any other signature (a
// get-or-create keyed by userID, two actor parameters, wrong role types) merely
// shares the name and is skipped.
func auditRoles(target *ssa.Function) (auditSinkRoles, bool) {
	roles := auditSinkRoles{actor: -1, source: -1}
	actorCount := 0
	sourceCount := 0
	for index, parameter := range target.Params {
		if auditActorParameterName(parameter.Name()) {
			roles.actor = index
			actorCount++
		}
		if auditSourceParameterNames[parameter.Name()] {
			roles.source = index
			sourceCount++
		}
	}
	if actorCount != 1 || sourceCount != 1 {
		return roles, false
	}
	if !auditActorRoleType(target.Params[roles.actor].Type()) || !auditSourceRoleType(target.Params[roles.source].Type()) {
		return roles, false
	}
	return roles, true
}

func auditActorRoleType(roleType types.Type) bool {
	underlying := types.Unalias(roleType).Underlying()
	if pointer, ok := underlying.(*types.Pointer); ok {
		underlying = types.Unalias(pointer.Elem()).Underlying()
	}
	basic, ok := underlying.(*types.Basic)
	return ok && basic.Info()&types.IsInteger != 0
}

func auditSourceRoleType(roleType types.Type) bool {
	basic, ok := types.Unalias(roleType).Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

func (a *auditActorAnalyzer) inspectSink(
	state auditState,
	human bool,
	call ssa.CallInstruction,
	target *ssa.Function,
) error {
	roles, inScope := auditRoles(target)
	if !inScope {
		return nil
	}
	actuals := auditCallActuals(call.Common())
	boundMethodValue := len(actuals)+1 == len(target.Params) && target.Object() != nil && func() bool {
		signature, ok := target.Object().Type().(*types.Signature)
		return ok && signature.Recv() != nil
	}()
	if boundMethodValue {
		roles.actor--
		roles.source--
	}
	if (!boundMethodValue && len(actuals) != len(target.Params)) || roles.actor < 0 || roles.actor >= len(actuals) || roles.source < 0 || roles.source >= len(actuals) {
		return fmt.Errorf("malformed audit sink call to %s: got %d actuals for %d formal parameters", target, len(actuals), len(target.Params))
	}

	actorActual := actuals[roles.actor]
	sourceActual := actuals[roles.source]
	actorTainted := auditValueDepends(actorActual, state.function, state.actor, auditTaintActor, make(map[ssa.Value]bool))
	actorZero := auditLiteralZeroOrNil(actorActual)
	adminZero := auditAdminLiteral(sourceActual) && actorZero
	if (human && (!actorTainted || actorZero)) || adminZero {
		if err := a.report(state, human, call, target, "actor_loss", "human audit action reaches "+target.Name()+" without its actor"); err != nil {
			return err
		}
	}
	if state.source.any() && !auditValueDepends(sourceActual, state.function, state.source, auditTaintSource, make(map[ssa.Value]bool)) {
		if err := a.report(state, human, call, target, "source_loss", "audit source is replaced before "+target.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (a *auditActorAnalyzer) report(
	state auditState,
	human bool,
	call ssa.CallInstruction,
	target *ssa.Function,
	pattern string,
	message string,
) error {
	position, file, err := a.sourcePositionForCall(call.Pos(), state.function, target)
	if err != nil {
		return fmt.Errorf("report %s at call to %s: %w", pattern, target, err)
	}
	key := auditFindingKey{
		file:    file.Path,
		line:    position.Line,
		column:  position.Column,
		sink:    target.Name(),
		pattern: pattern,
	}
	if a.reported[key] {
		return nil
	}
	a.reported[key] = true

	violation := a.rule.CreateViolation(file.Path, position.Line, message)
	violation.WithColumn(position.Column)
	violation.WithCode(file.GetLine(position.Line))
	violation.WithSuggestion("Forward the original audit actor and source through every synchronous wrapper")
	violation.WithContext("pattern", pattern)
	violation.WithContext("sink", target.Name())
	violation.WithContext("function", state.function.Name())
	violation.WithContext("human_action", human)
	a.violations = append(a.violations, violation)
	return nil
}

func (a *auditActorAnalyzer) sourcePosition(pos token.Pos) (token.Position, *core.FileContext, error) {
	if pos == token.NoPos {
		return token.Position{}, nil, errors.New("source sink call has no source position")
	}
	position := a.project.FileSet.PositionFor(pos, false)
	if !position.IsValid() || position.Filename == "" || position.Line <= 0 {
		return token.Position{}, nil, fmt.Errorf("source sink call position %d is invalid or unmappable", pos)
	}
	file, err := a.project.File(position.Filename)
	if err != nil {
		return token.Position{}, nil, fmt.Errorf("map valid source sink call position %s: %w", position, err)
	}
	return position, file, nil
}

// sourcePositionForCall maps calls synthesized by SSA (bound methods, method
// thunks, and promoted method wrappers) to the source call that enters the
// synthesized function.
func (a *auditActorAnalyzer) sourcePositionForCall(pos token.Pos, caller, sink *ssa.Function) (token.Position, *core.FileContext, error) {
	if pos != token.NoPos {
		return a.sourcePosition(pos)
	}
	position, ok := a.sourceCallPosition(caller, make(map[*ssa.Function]bool))
	if ok {
		return a.sourcePosition(position)
	}
	if position, ok = a.sourceSinkCallPosition(sink); ok {
		return a.sourcePosition(position)
	}
	return a.sourcePosition(token.NoPos)
}

func (a *auditActorAnalyzer) sourceSinkCallPosition(sink *ssa.Function) (token.Pos, bool) {
	if sink == nil || sink.Object() == nil {
		return token.NoPos, false
	}
	sinkSignature, hasSinkSignature := auditCallableSignature(sink.Object().Type())
	for _, packageContext := range a.project.Packages {
		if packageContext == nil || packageContext.Package == nil || packageContext.Package.TypesInfo == nil {
			continue
		}
		sourceFiles := auditSourceFileSet(packageContext.Files)
		for _, file := range packageContext.Package.Syntax {
			filePos := a.project.FileSet.PositionFor(file.Pos(), false)
			if !filePos.IsValid() || !sourceFiles[filepath.Clean(filePos.Filename)] {
				continue
			}
			var position token.Pos
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == sink.Name() {
					selection := packageContext.Package.TypesInfo.Selections[selector]
					if selection != nil && selection.Obj().Pos() == sink.Object().Pos() {
						position = call.Pos()
						return false
					}
				}
				callSignature, hasCallSignature := auditCallableSignature(packageContext.Package.TypesInfo.TypeOf(call.Fun))
				if hasSinkSignature && hasCallSignature && types.Identical(callSignature, sinkSignature) {
					position = call.Pos()
					return false
				}
				return true
			})
			if position != token.NoPos {
				return position, true
			}
		}
	}
	return token.NoPos, false
}

func (a *auditActorAnalyzer) sourceCallPosition(function *ssa.Function, visited map[*ssa.Function]bool) (token.Pos, bool) {
	if function == nil || visited[function] {
		return token.NoPos, false
	}
	visited[function] = true
	var synthesizedCaller *ssa.Function
	for _, site := range a.callSites[function] {
		if site.call.Pos() != token.NoPos && a.isSourceFunction(site.caller) {
			return site.call.Pos(), true
		}
		if site.caller != nil && !a.isSourceFunction(site.caller) {
			synthesizedCaller = site.caller
		}
	}
	if synthesizedCaller != nil {
		return a.sourceCallPosition(synthesizedCaller, visited)
	}
	return token.NoPos, false
}

type auditTaintKind uint8

const (
	auditTaintActor auditTaintKind = iota
	auditTaintSource
)

func auditValueDepends(
	value ssa.Value,
	function *ssa.Function,
	bits auditTaintBits,
	kind auditTaintKind,
	visited map[ssa.Value]bool,
) bool {
	if value == nil || visited[value] {
		return false
	}
	visited[value] = true

	switch current := value.(type) {
	case *ssa.Parameter:
		return current.Parent() == function && bits.has(auditParameterIndex(function, current))
	case *ssa.FreeVar:
		index := auditFreeVarIndex(function, current)
		return index >= 0 && bits.has(len(function.Params)+index)
	case *ssa.Field:
		return auditFieldDepends(current.X, current.Field, false, function, bits, kind, visited)
	case *ssa.FieldAddr:
		return auditFieldDepends(current.X, current.Field, true, function, bits, kind, visited)
	case *ssa.Index:
		return auditValueDepends(current.X, function, bits, kind, visited)
	case *ssa.IndexAddr:
		return auditValueDepends(current.X, function, bits, kind, visited)
	case *ssa.Alloc:
		return auditAllocDepends(current, function, bits, kind, visited)
	case *ssa.Call:
		return kind == auditTaintActor && auditHumanCallNames[auditCalledName(current.Common())]
	}
	if !auditTransitiveDependencyValue(value) {
		return false
	}
	node, ok := value.(ssa.Node)
	if !ok {
		return false
	}
	var operands [4]*ssa.Value
	for _, operand := range node.Operands(operands[:0]) {
		if operand != nil && auditValueDepends(*operand, function, bits, kind, visited) {
			return true
		}
	}
	return false
}

func auditFieldDepends(
	value ssa.Value,
	field int,
	address bool,
	function *ssa.Function,
	bits auditTaintBits,
	kind auditTaintKind,
	visited map[ssa.Value]bool,
) bool {
	name := auditFieldName(value.Type(), field, address)
	if kind == auditTaintActor && auditActorFieldName(name) {
		return true
	}
	if kind == auditTaintActor && name == "ID" && auditIntrinsicHumanValue(value, make(map[ssa.Value]bool)) {
		return true
	}
	return auditValueDepends(value, function, bits, kind, visited)
}

func auditAllocDepends(
	allocation *ssa.Alloc,
	function *ssa.Function,
	bits auditTaintBits,
	kind auditTaintKind,
	visited map[ssa.Value]bool,
) bool {
	if references := allocation.Referrers(); references != nil {
		for _, reference := range *references {
			store, ok := reference.(*ssa.Store)
			if ok && store.Addr == allocation && auditValueDepends(store.Val, function, bits, kind, visited) {
				return true
			}
		}
	}
	return false
}

func auditTransitiveDependencyValue(value ssa.Value) bool {
	switch value.(type) {
	case *ssa.Phi, *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.Extract,
		*ssa.UnOp, *ssa.BinOp, *ssa.MakeInterface, *ssa.TypeAssert:
		return true
	default:
		return false
	}
}

func auditParameterIndex(function *ssa.Function, parameter *ssa.Parameter) int {
	for index, candidate := range function.Params {
		if candidate == parameter {
			return index
		}
	}
	return -1
}

func auditFreeVarIndex(function *ssa.Function, variable *ssa.FreeVar) int {
	for index, candidate := range function.FreeVars {
		if candidate == variable {
			return index
		}
	}
	return -1
}

// hasHumanRoot memoizes auditFunctionHasHumanRoot: a function is analyzed in
// many taint states.
func (a *auditActorAnalyzer) hasHumanRoot(function *ssa.Function) bool {
	human, done := a.humanRoots[function]
	if !done {
		human = auditFunctionHasHumanRoot(function)
		a.humanRoots[function] = human
	}
	return human
}

func auditFunctionHasHumanRoot(function *ssa.Function) bool {
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			value, ok := instruction.(ssa.Value)
			if ok && auditIntrinsicHumanValue(value, make(map[ssa.Value]bool)) {
				return true
			}
		}
	}
	return false
}

func auditIntrinsicHumanValue(value ssa.Value, visited map[ssa.Value]bool) bool {
	if value == nil || visited[value] {
		return false
	}
	visited[value] = true
	switch current := value.(type) {
	case *ssa.Call:
		return auditHumanCallNames[auditCalledName(current.Common())]
	case *ssa.Extract:
		return auditIntrinsicHumanValue(current.Tuple, visited)
	case *ssa.Field:
		return auditActorFieldName(auditFieldName(current.X.Type(), current.Field, false)) ||
			auditIntrinsicHumanValue(current.X, visited)
	case *ssa.FieldAddr:
		return auditActorFieldName(auditFieldName(current.X.Type(), current.Field, true)) ||
			auditIntrinsicHumanValue(current.X, visited)
	case *ssa.UnOp:
		return auditIntrinsicHumanValue(current.X, visited)
	case *ssa.Convert:
		return auditIntrinsicHumanValue(current.X, visited)
	case *ssa.ChangeType:
		return auditIntrinsicHumanValue(current.X, visited)
	case *ssa.ChangeInterface:
		return auditIntrinsicHumanValue(current.X, visited)
	case *ssa.MakeInterface:
		return auditIntrinsicHumanValue(current.X, visited)
	case *ssa.Phi:
		for _, edge := range current.Edges {
			if auditIntrinsicHumanValue(edge, visited) {
				return true
			}
		}
	}
	return false
}

func auditActorFieldName(name string) bool {
	return auditActorFieldNames[name] || auditActorParameterName(name)
}

func auditCalledName(common *ssa.CallCommon) string {
	if common == nil {
		return ""
	}
	if callee := common.StaticCallee(); callee != nil {
		return callee.Name()
	}
	if common.Method != nil {
		return common.Method.Name()
	}
	return ""
}

func auditFieldName(valueType types.Type, index int, address bool) string {
	typeValue := types.Unalias(valueType)
	if address {
		pointer, ok := typeValue.Underlying().(*types.Pointer)
		if !ok {
			return ""
		}
		typeValue = types.Unalias(pointer.Elem())
	}
	structure, ok := typeValue.Underlying().(*types.Struct)
	if !ok || index < 0 || index >= structure.NumFields() {
		return ""
	}
	return structure.Field(index).Name()
}

func auditLiteralZeroOrNil(value ssa.Value) bool {
	constantValue, ok := value.(*ssa.Const)
	if !ok {
		return false
	}
	if constantValue.IsNil() {
		return true
	}
	return constantValue.Value != nil && constant.Sign(constantValue.Value) == 0
}

func auditAdminLiteral(value ssa.Value) bool {
	constantValue, ok := value.(*ssa.Const)
	return ok && constantValue.Value != nil && constantValue.Value.Kind() == constant.String &&
		strings.HasPrefix(constant.StringVal(constantValue.Value), "admin")
}
