package patternkit

import "testing"

func TestIsDataAccessReceiver(t *testing.T) {
	for name, want := range map[string]bool{
		"db": true, "ledgerDB": true, "repo": true, "walletRepo": true, "repository": true, "Repository": true,
		"OrderRepository": true, "store": true, "Store": true, "userStore": true, "user_store": true, "datastore": true,
		"orderDao": true, "orderDAO": true, "dao": true, "blueQuerier": true, "querier": true,
		// The end of a word is not the word.
		"restore": false, "Restore": false, "inquerier": false, "ctx": false, "": false, "adb": false,
	} {
		if got := IsDataAccessReceiver(name); got != want {
			t.Errorf("IsDataAccessReceiver(%q) = %v, want %v", name, got, want)
		}
	}
}
