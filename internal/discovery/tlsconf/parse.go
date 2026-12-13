package tlsconf

import (
	"bytes"
	"strings"
)

// Stmt is one directive: its name and arguments, with the 1-based line of
// the directive name.
type Stmt struct {
	Name string
	Args []string
	Line int
}

const maxTokens = 4096 // per statement; longer ones are truncated, never fail

// ParseNginx tokenizes nginx configuration. Statements end at ';' or at '{'
// (block header); '}' discards any partial statement. '#' starts a comment at
// the start of a token. Quoted arguments honour backslash escapes, and a
// statement may span lines. It never fails: malformed input yields fewer
// statements.
func ParseNginx(data []byte) []Stmt {
	var out []Stmt
	var cur []string
	line, startLine := 1, 0
	flush := func() {
		if len(cur) > 0 {
			out = append(out, Stmt{Name: cur[0], Args: append([]string(nil), cur[1:]...), Line: startLine})
		}
		cur = nil
	}
	add := func(tok string) {
		if len(cur) == 0 {
			startLine = line
		}
		if len(cur) < maxTokens {
			cur = append(cur, tok)
		}
	}
	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == ';' || c == '{':
			flush()
			i++
		case c == '}':
			cur = nil
			i++
		case c == '"' || c == '\'':
			var tok strings.Builder
			startAt := line
			i++
			for i < len(data) && data[i] != c {
				if data[i] == '\\' && i+1 < len(data) {
					i++
				}
				if data[i] == '\n' {
					line++
				}
				tok.WriteByte(data[i])
				i++
			}
			i++ // closing quote (or end of input)
			if len(cur) == 0 {
				startLine = startAt
			}
			if len(cur) < maxTokens {
				cur = append(cur, tok.String())
			}
		default:
			j := i
			for j < len(data) {
				d := data[j]
				if d == '$' && j+1 < len(data) && data[j+1] == '{' { // ${var}
					for j < len(data) && data[j] != '}' && data[j] != '\n' {
						j++
					}
					if j < len(data) && data[j] == '}' {
						j++
					}
					continue
				}
				if d == ' ' || d == '\t' || d == '\r' || d == '\n' || d == '\f' || d == '\v' || d == ';' || d == '{' || d == '}' {
					break
				}
				j++
			}
			if j == i { // lone unexpected byte; always make progress
				j = i + 1
			}
			add(string(data[i:j]))
			i = j
		}
	}
	flush()
	return out
}

// ParseApache tokenizes Apache httpd configuration: one directive per
// logical line, where a trailing backslash continues the line. Only
// whole-line '#' comments exist. Arguments may be "double" or 'single'
// quoted with backslash escapes. It never fails.
func ParseApache(data []byte) []Stmt {
	var out []Stmt
	lines := bytes.Split(data, []byte{'\n'})
	for n := 0; n < len(lines); n++ {
		first := n + 1
		logical := bytes.TrimRight(lines[n], "\r")
		for bytes.HasSuffix(logical, []byte{'\\'}) && n+1 < len(lines) {
			n++
			logical = append(logical[:len(logical)-1:len(logical)-1], bytes.TrimRight(lines[n], "\r")...)
		}
		logical = bytes.TrimLeft(logical, " \t")
		if len(logical) == 0 || logical[0] == '#' {
			continue
		}
		toks := splitApacheArgs(string(logical))
		if len(toks) == 0 {
			continue
		}
		out = append(out, Stmt{Name: toks[0], Args: toks[1:], Line: first})
	}
	return out
}

func splitApacheArgs(s string) []string {
	var toks []string
	for i := 0; i < len(s) && len(toks) < maxTokens; {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			i++
			for i < len(s) && s[i] != c {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
			toks = append(toks, b.String())
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' {
				j++
			}
			toks = append(toks, s[i:j])
			i = j
		}
	}
	return toks
}

// GroupList is the result of parsing an OpenSSL 3.5 group-list string.
type GroupList struct {
	Groups        []string // names remaining after '-' removals, in order, without prefixes
	Default       bool     // contains the DEFAULT pseudo group: built-in list included
	RemovedHybrid bool     // an explicit '-' removed a ML-KEM group
	Malformed     bool     // empty entry (leading/trailing/double separator)
}

// ParseGroups parses the SSL_CTX_set1_groups_list syntax: entries are separated
// by ':' (or '/', which separates tuples), each entry may be preceded by any
// of '*' (keyshare), '?' (optional) and '-' (remove), and DEFAULT selects the
// built-in list. Names compare case-insensitively.
func ParseGroups(s string) GroupList {
	var g GroupList
	for _, entry := range strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '/' }) {
		remove := false
		for len(entry) > 0 && (entry[0] == '*' || entry[0] == '?' || entry[0] == '-') {
			if entry[0] == '-' {
				remove = true
			}
			entry = entry[1:]
		}
		if entry == "" {
			g.Malformed = true
			continue
		}
		if strings.EqualFold(entry, "DEFAULT") {
			if !remove {
				g.Default = true
			}
			continue
		}
		if remove {
			if isMLKEM(entry) {
				g.RemovedHybrid = true
			}
			kept := g.Groups[:0]
			for _, x := range g.Groups {
				if !strings.EqualFold(x, entry) {
					kept = append(kept, x)
				}
			}
			g.Groups = kept
			continue
		}
		g.Groups = append(g.Groups, entry)
	}
	if strings.HasPrefix(s, ":") || strings.HasSuffix(s, ":") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		g.Malformed = true
	}
	return g
}

// isMLKEM reports whether a group name contains ML-KEM. The OpenSSL 3.5
// manual names three hybrids (X25519MLKEM768, SecP256r1MLKEM768,
// SecP384r1MLKEM1024); matching on "mlkem" also keeps a pure ML-KEM group
// from being reported as missing PQ support.
func isMLKEM(name string) bool { return strings.Contains(strings.ToLower(name), "mlkem") }

// PinnedWithoutHybrid reports whether the list fixes the offered groups to a
// set with no ML-KEM group, or explicitly removes one.
func (g GroupList) PinnedWithoutHybrid() bool {
	for _, x := range g.Groups {
		if isMLKEM(x) {
			return false
		}
	}
	if g.RemovedHybrid {
		return true
	}
	return !g.Default && len(g.Groups) > 0
}
