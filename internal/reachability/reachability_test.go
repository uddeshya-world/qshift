package reachability

import "testing"

func TestEnum(t *testing.T) {
	want := []string{"REACHABLE_PRODUCTION", "REACHABLE_STATIC", "DORMANT_LIBRARY", "UNKNOWN"}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("got %d values, want %d", len(all), len(want))
	}
	for i, v := range all {
		if string(v) != want[i] || !v.Valid() {
			t.Errorf("value %d = %q", i, v)
		}
	}
	if Reachability("UNCORRELATED").Valid() || Reachability("").Valid() {
		t.Error("invalid values accepted")
	}
}
