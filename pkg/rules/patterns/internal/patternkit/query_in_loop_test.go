package patternkit

import "testing"

func TestIsStoreType(t *testing.T) {
	for name, want := range map[string]bool{
		"example.com/app/storage.store": true, "example.com/app/postgres.repo": true, "example.com/app/db.repository": true,
		"example.com/app/storage.OrderStore": true, "store": true, "example.com/app/storage.Repository[example.com/app/model.Order]": true,
		"example.com/app/store.restore": false, "example.com/app/repo.Client": false, "example.com/store.v2/api.Client": false, "": false,
	} {
		if got := IsStoreType(name); got != want {
			t.Errorf("IsStoreType(%q) = %v, want %v", name, got, want)
		}
	}
}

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
