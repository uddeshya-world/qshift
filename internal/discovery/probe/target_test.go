package probe

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"example.com", "example.com:443", false},
		{"Example.COM.", "example.com:443", false},
		{"example.com:8443", "example.com:8443", false},
		{"https://example.com/login?x=1", "example.com:443", false},
		{"https://example.com:9443/", "example.com:9443", false},
		{"example.com/path", "example.com:443", false},
		{"[::1]:8443", "[::1]:8443", false},
		{"[::1]", "[::1]:443", false},
		{"::1", "[::1]:443", false},
		{"10.0.0.1", "10.0.0.1:443", false},
		{"http://example.com", "", true},
		{"", "", true},
		{"   ", "", true},
	}
	for _, tc := range tests {
		got, err := ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: want error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil || got.String() != tc.want {
			t.Errorf("%q: got %q, %v; want %q", tc.in, got.String(), err, tc.want)
		}
	}
}

func TestReadTargetsDedupSortsAndSkipsComments(t *testing.T) {
	in := `# prod
b.example.com
a.example.com:443   # same as below
https://a.example.com/

c.example.com:8443
`
	got, err := ReadTargets(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, tg := range got {
		s = append(s, tg.String())
	}
	want := "a.example.com:443,b.example.com:443,c.example.com:8443"
	if strings.Join(s, ",") != want {
		t.Errorf("got %v, want %s", s, want)
	}
}
