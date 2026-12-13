package tlsconf

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strings"
)

const maxJSONDepth = 64

// jnode is a JSON value with the line of every object key kept.
type jnode struct {
	obj  []jmember
	arr  []*jnode
	str  string
	isOb bool
	isAr bool
	isSt bool
}

type jmember struct {
	key  string
	line int
	val  *jnode
}

type lineIndex []int // offsets of '\n'

func newLineIndex(data []byte) lineIndex {
	var li lineIndex
	for i, b := range data {
		if b == '\n' {
			li = append(li, i)
		}
	}
	return li
}

// at returns the 1-based line containing byte offset off.
func (li lineIndex) at(off int64) int {
	return 1 + sort.Search(len(li), func(i int) bool { return int64(li[i]) >= off })
}

func readNode(dec *json.Decoder, li lineIndex, depth int) (*jnode, error) {
	if depth > maxJSONDepth {
		return nil, io.ErrUnexpectedEOF
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &jnode{isOb: true}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := kt.(string)
				line := li.at(dec.InputOffset() - 1)
				v, err := readNode(dec, li, depth+1)
				if err != nil {
					return nil, err
				}
				n.obj = append(n.obj, jmember{key: key, line: line, val: v})
			}
			_, err := dec.Token() // closing '}'
			return n, err
		case '[':
			n := &jnode{isAr: true}
			for dec.More() {
				v, err := readNode(dec, li, depth+1)
				if err != nil {
					return nil, err
				}
				n.arr = append(n.arr, v)
			}
			_, err := dec.Token()
			return n, err
		}
		return nil, io.ErrUnexpectedEOF
	case string:
		return &jnode{isSt: true, str: t}, nil
	}
	return &jnode{}, nil // number, bool, null
}

func (n *jnode) get(names ...string) (jmember, bool) {
	if n == nil || !n.isOb {
		return jmember{}, false
	}
	for _, m := range n.obj {
		for _, name := range names {
			if m.key == name {
				return m, true
			}
		}
	}
	return jmember{}, false
}

// AnalyzeEnvoy analyses an Envoy JSON configuration. YAML is not supported.
// protojson accepts snake_case and lowerCamelCase field names; both are read.
// Invalid JSON yields no findings.
func AnalyzeEnvoy(data []byte) []Result {
	trimmed := bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	root, err := readNode(dec, newLineIndex(data), 0)
	if err != nil || root == nil {
		return nil
	}
	return analyzeEnvoyTree(root)
}

// analyzeEnvoyTree walks a parsed Envoy document (from JSON or YAML) for
// TlsParameters and certificate chain files.
func analyzeEnvoyTree(root *jnode) []Result {
	var out []Result
	var walk func(n *jnode)
	walk = func(n *jnode) {
		if n == nil {
			return
		}
		for _, m := range n.arr {
			walk(m)
		}
		for _, m := range n.obj {
			switch m.key {
			case "tls_params", "tlsParams":
				out = append(out, envoyParams(m.val)...)
			case "certificate_chain", "certificateChain":
				if f, ok := m.val.get("filename"); ok && f.val.isSt && f.val.str != "" {
					out = append(out, certRef(Envoy, m.key+".filename", f.val.str, CtxUnknown, ScopeEnvoy, f.line, f.val.str))
				}
			}
			walk(m.val)
		}
	}
	walk(root)
	return out
}

func envoyParams(p *jnode) []Result {
	var out []Result
	if m, ok := p.get("tls_maximum_protocol_version", "tlsMaximumProtocolVersion"); ok && m.val.isSt {
		switch v := m.val.str; v {
		case "TLSv1_0", "TLSv1_1", "TLSv1_2":
			out = append(out, newResult(RuleTLS13Disabled, Envoy, m.key, v, CtxUnknown, ScopeEnvoy, m.line,
				"tls_maximum_protocol_version caps the connection below TLS 1.3"))
		}
	}
	if m, ok := p.get("ecdh_curves", "ecdhCurves"); ok && m.val.isAr && len(m.val.arr) > 0 {
		var names []string
		hybrid := false
		for _, e := range m.val.arr {
			if e.isSt {
				names = append(names, e.str)
				if strings.EqualFold(e.str, "X25519MLKEM768") {
					hybrid = true
				}
			}
		}
		if !hybrid && len(names) > 0 {
			out = append(out, newResult(RuleGroupsNoHyb, Envoy, m.key, strings.Join(names, ","), CtxUnknown, ScopeEnvoy, m.line,
				"Envoy docs (1.41-dev, checked 2026-12-12) list X25519MLKEM768 first in the default curves; setting ecdh_curves replaces the default. Older releases may default differently"))
		}
	}
	return out
}
