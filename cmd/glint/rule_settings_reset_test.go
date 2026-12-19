package main

import (
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// moreSettings are settings rules read without declaring them, with a value
// that is not the default one.
var moreSettings = map[string]map[string]any{
	"instruction-size":      {"max_bytes": 40000, "max_chars": 50000, "near_percent": 77},
	"magic-number":          {"min_value": 77},
	"shell-script-size":     {"max_bytes": 40000},
	"test-without-parallel": {"require": true},
}

// Rules are one set for the whole process: a root configured without a
// setting must get the default of every rule, not the value the root before
// it was configured with.
func TestRuleSettingsDoNotPassToNextRoot(t *testing.T) {
	checked := 0
	for _, rule := range rules.All() {
		settings := map[string]any{}
		if declared, ok := rule.(interface{ SettingSpecs() []rules.SettingSpec }); ok {
			for _, spec := range declared.SettingSpecs() {
				settings[spec.Key] = spec.Example
			}
		}
		for key, value := range moreSettings[rule.Name()] {
			settings[key] = value
		}
		if len(settings) == 0 {
			continue
		}
		checked++
		encoded, err := yaml.Marshal(settings)
		require.NoError(t, err)
		var fromFile map[string]any
		require.NoError(t, yaml.Unmarshal(encoded, &fromFile))

		require.NoError(t, rule.Configure(nil), rule.Name())
		before := ruleFields(rule)
		require.NoError(t, rule.Configure(fromFile), rule.Name())
		require.NoError(t, rule.Configure(nil), rule.Name())
		for name, value := range ruleFields(rule) {
			assert.True(t, reflect.DeepEqual(before[name], value), "%s keeps %s of the root before: %v, was %v", rule.Name(), name, value, before[name])
		}
	}
	t.Logf("%d rules with settings", checked)
	assert.Greater(t, checked, len(moreSettings))
}

// ruleFields returns the values of the fields of a rule, without functions,
// which cannot be compared, and locks.
func ruleFields(rule rules.Rule) map[string]any {
	fields := map[string]any{}
	value := reflect.ValueOf(rule).Elem()
	for i := range value.NumField() {
		field, kind := value.Field(i), value.Type().Field(i)
		if field.Kind() == reflect.Func || strings.HasPrefix(kind.Type.String(), "sync.") {
			continue
		}
		fields[kind.Name] = reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface()
	}
	return fields
}
