package main

import "testing"

func TestCheckHasFullFlag(t *testing.T) {
	if checkCmd.Flags().Lookup("full") == nil {
		t.Fatal("check must offer --full")
	}
}
