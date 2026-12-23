package gorules

// The flag in a field of the value that indexes the map keeps the finding.

// Appending to the slice under a key is the zero-value idiom: no comma-ok is
// needed even when the key is a flag.

// Appending under one key to the slice read under another key is a lookup
// without comma-ok: the read key is not the written one.

// The idiom in parentheses is the same idiom.

// A map entry assigned from a call with two results is no append idiom: the
// later read under the flag is a lookup without comma-ok.
