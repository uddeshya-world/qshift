package tlsconf

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	maxYAMLDepth   = 64
	maxYAMLAliases = 100
	maxYAMLDocs    = 10000
	maxSecretCert  = 1 << 20
)

// yamlKeywords gate parsing: a YAML file with none of these cannot be a
// Kubernetes object or an Envoy configuration, so it is not parsed at all.
var yamlKeywords = [][]byte{[]byte("apiVersion"), []byte("static_resources"), []byte("dynamic_resources"), []byte("envoy.extensions")}

var errYAMLLimits = errors.New("yaml limits exceeded")

// validateYAML enforces the depth and alias limits. Aliases are never
// followed anywhere in this package, so alias expansion cannot amplify input.
func validateYAML(n *yaml.Node, depth int, aliases *int) error {
	if depth > maxYAMLDepth {
		return errYAMLLimits
	}
	if n.Kind == yaml.AliasNode {
		if *aliases++; *aliases > maxYAMLAliases {
			return errYAMLLimits
		}
		return nil
	}
	for _, c := range n.Content {
		if err := validateYAML(c, depth+1, aliases); err != nil {
			return err
		}
	}
	return nil
}

// mget returns the key and value nodes of key in mapping n.
func mget(n *yaml.Node, key string) (k, v *yaml.Node) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return n.Content[i], n.Content[i+1]
		}
	}
	return nil, nil
}

func mpath(n *yaml.Node, keys ...string) (k, v *yaml.Node) {
	v = n
	for _, key := range keys {
		k, v = mget(v, key)
		if v == nil {
			return nil, nil
		}
	}
	return k, v
}

func scalarOf(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

func str(n *yaml.Node, keys ...string) (string, bool) {
	_, v := mpath(n, keys...)
	return scalarOf(v)
}

// toJnode converts a YAML node to the tree the Envoy analysis walks. Aliases
// become empty nodes.
func toJnode(n *yaml.Node, depth int) (*jnode, error) {
	if depth > maxYAMLDepth {
		return nil, errYAMLLimits
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return &jnode{}, nil
		}
		return toJnode(n.Content[0], depth+1)
	case yaml.MappingNode:
		out := &jnode{isOb: true}
		for i := 0; i+1 < len(n.Content); i += 2 {
			v, err := toJnode(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			out.obj = append(out.obj, jmember{key: n.Content[i].Value, line: n.Content[i].Line, val: v})
		}
		return out, nil
	case yaml.SequenceNode:
		out := &jnode{isAr: true}
		for _, c := range n.Content {
			v, err := toJnode(c, depth+1)
			if err != nil {
				return nil, err
			}
			out.arr = append(out.arr, v)
		}
		return out, nil
	case yaml.ScalarNode:
		if n.Tag == "!!str" {
			return &jnode{isSt: true, str: n.Value}, nil
		}
	}
	return &jnode{}, nil
}

func isEnvoyTree(n *jnode, depth int) bool {
	if n == nil || depth > maxYAMLDepth {
		return false
	}
	for _, m := range n.obj {
		switch {
		case depth == 0 && (m.key == "static_resources" || m.key == "dynamic_resources"):
			return true
		case m.key == "@type" && m.val.isSt && strings.Contains(m.val.str, "envoy.extensions.transport_sockets.tls"):
			return true
		}
		if isEnvoyTree(m.val, depth+1) {
			return true
		}
	}
	for _, e := range n.arr {
		if isEnvoyTree(e, depth+1) {
			return true
		}
	}
	return false
}

// AnalyzeYAML analyses a (multi-document) YAML file: Kubernetes objects
// (apiVersion and kind present) and Envoy configurations. Anything else is
// ignored silently. Files that fail to parse (most Helm templates, syntax
// errors) are flagged Unparsed. A file that parses despite template markup is
// analysed: a value that is not a plain scalar, or that contains "{{", is
// counted as dynamic and yields no finding, while literal values still count
// (a Helm chart's literal setting is what gets rendered).
func AnalyzeYAML(data []byte) Analysis {
	var an Analysis
	hit := false
	for _, k := range yamlKeywords {
		if bytes.Contains(data, k) {
			hit = true
			break
		}
	}
	if !hit {
		return an
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for docs := 0; docs < maxYAMLDocs; docs++ {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if !errors.Is(err, io.EOF) {
				an.Unparsed = true
			}
			break
		}
		root := &doc
		if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
			root = doc.Content[0]
		}
		aliases := 0
		if validateYAML(root, 0, &aliases) != nil {
			an.Unparsed = true
			continue
		}
		if root.Kind != yaml.MappingNode {
			continue
		}
		_, apiV := mget(root, "apiVersion")
		_, kind := mget(root, "kind")
		if apiV != nil && kind != nil {
			analyzeKube(root, &an)
			continue
		}
		if j, err := toJnode(root, 0); err == nil && isEnvoyTree(j, 0) {
			an.Results = append(an.Results, analyzeEnvoyTree(j)...)
		} else if err != nil {
			an.Unparsed = true
		}
	}
	return an
}

func kubeCtx(kind, ns, name string) string {
	if ns == "" {
		ns = "-"
	}
	return kind + "/" + ns + "/" + name
}

// kubeLit reads a scalar setting. Template expressions ("{{ ... }}") and
// non-scalar values (an unquoted Helm expression parses as a flow mapping) are
// counted as dynamic.
func kubeLit(v *yaml.Node, an *Analysis) (string, bool) {
	s, ok := scalarOf(v)
	if !ok || strings.Contains(s, "{{") {
		an.Dynamic++
		return "", false
	}
	return s, true
}

func analyzeKube(root *yaml.Node, an *Analysis) {
	apiVersion, _ := str(root, "apiVersion")
	kind, _ := str(root, "kind")
	name, _ := str(root, "metadata", "name")
	ns, _ := str(root, "metadata", "namespace")
	ctx := kubeCtx(kind, ns, name)

	switch {
	case kind == "ConfigMap":
		_, data := mget(root, "data")
		if k, v := mget(data, "ssl-protocols"); v != nil {
			if s, ok := kubeLit(v, an); ok {
				an.Results = append(an.Results, kubeProtocols(s, "ssl-protocols", ctx, CtxServer, k.Line, ScopeIngressNginxCM)...)
			}
		}
		if k, v := mget(data, "ssl-ecdh-curve"); v != nil {
			if s, ok := kubeLit(v, an); ok && !strings.EqualFold(strings.TrimSpace(s), "auto") {
				an.Results = append(an.Results, kubeGroups(s, "ssl-ecdh-curve", ctx, CtxServer, k.Line, ScopeIngressNginxCM)...)
			}
		}
	case kind == "Ingress":
		if h, ok := kubeIngressHosts(root, ns, ctx); ok {
			an.Hosts = append(an.Hosts, h)
		}
		_, ann := mpath(root, "metadata", "annotations")
		if k, v := mget(ann, "nginx.ingress.kubernetes.io/proxy-ssl-protocols"); v != nil {
			if s, ok := kubeLit(v, an); ok {
				an.Results = append(an.Results, kubeProtocols(s, "nginx.ingress.kubernetes.io/proxy-ssl-protocols", ctx, CtxProxy, k.Line, ScopeIngressNginxAnn)...)
			}
		}
		scopes := []string{ScopeALBPolicies, ScopeLBCIngress}
		const policy, cert = "alb.ingress.kubernetes.io/ssl-policy", "alb.ingress.kubernetes.io/certificate-arn"
		if k, v := mget(ann, policy); v != nil {
			if s, ok := kubeLit(v, an); ok {
				an.Results = append(an.Results, classifyELB(s, Kubernetes, policy, ctx, CtxServer, k.Line, scopes)...)
			}
		} else if k, _ := mget(ann, cert); k != nil {
			an.Results = append(an.Results, classifyELB(TerraformELBDefault, Kubernetes, policy, ctx, CtxServer, k.Line, scopes,
				"ssl-policy annotation unset; AWS Load Balancer Controller default "+TerraformELBDefault)...)
		}
	case kind == "Service":
		_, ann := mpath(root, "metadata", "annotations")
		scopes := []string{ScopeNLBPolicies, ScopeLBCService}
		const policy, cert = "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy", "service.beta.kubernetes.io/aws-load-balancer-ssl-cert"
		if k, v := mget(ann, policy); v != nil {
			if s, ok := kubeLit(v, an); ok {
				an.Results = append(an.Results, classifyELB(s, Kubernetes, policy, ctx, CtxServer, k.Line, scopes)...)
			}
		} else if k, _ := mget(ann, cert); k != nil {
			an.Results = append(an.Results, classifyELB(TerraformELBDefault, Kubernetes, policy, ctx, CtxServer, k.Line, scopes,
				"ssl-negotiation-policy annotation unset; AWS Load Balancer Controller default "+TerraformELBDefault)...)
		}
	case kind == "Certificate" && strings.HasPrefix(apiVersion, "cert-manager.io/"):
		an.Results = append(an.Results, kubeCertManager(root, ctx, an)...)
	case kind == "Secret":
		kubeSecret(root, ns, name, an)
	}
}

func kubeProtocols(value, directive, ctx, side string, line int, scope string) []Result {
	set := map[string]bool{}
	for _, p := range strings.Fields(value) {
		set[strings.ToLower(p)] = true
	}
	if len(set) == 0 {
		return nil
	}
	scopes := []string{scope}
	var out []Result
	if !set["tlsv1.3"] {
		out = append(out, iacResult(RuleTLS13Disabled, Kubernetes, directive, value, ctx, side, line, scopes))
	}
	var legacy []string
	for _, p := range []string{"sslv2", "sslv3", "tlsv1", "tlsv1.1"} {
		if set[p] {
			legacy = append(legacy, p)
		}
	}
	if len(legacy) > 0 {
		out = append(out, iacResult(RuleLegacy, Kubernetes, directive, value, ctx, side, line, scopes, "enabled legacy protocols: "+strings.Join(legacy, ", ")))
	}
	return out
}

func kubeGroups(value, directive, ctx, side string, line int, scope string) []Result {
	g := ParseGroups(value)
	if !g.PinnedWithoutHybrid() {
		return nil
	}
	return []Result{iacResult(RuleGroupsNoHyb, Kubernetes, directive, value, ctx, side, line, []string{scope},
		"the scanner cannot know the linked OpenSSL version; OpenSSL 3.5+ defaults offer X25519MLKEM768 only when the list is not pinned")}
}

func kubeCertManager(root *yaml.Node, ctx string, an *Analysis) []Result {
	scopes := []string{ScopeCertManager}
	k, alg := mpath(root, "spec", "privateKey", "algorithm")
	line := root.Line
	if sk, _ := mget(root, "spec"); sk != nil {
		line = sk.Line
	}
	if k != nil {
		line = k.Line
	}
	if alg == nil {
		return []Result{iacResult(RuleClassicalKey, Kubernetes, "spec.privateKey.algorithm", "unknown", ctx, "", line, scopes,
			"not set; cert-manager default not verified", "cert-manager supports RSA, ECDSA and Ed25519 keys, all quantum-vulnerable")}
	}
	a, ok := kubeLit(alg, an)
	if !ok {
		return nil
	}
	size, _ := str(root, "spec", "privateKey", "size")
	if strings.Contains(size, "{{") {
		an.Dynamic++
		return nil
	}
	value := ""
	switch a {
	case "RSA":
		if size == "" {
			size = "2048"
		}
		value = "RSA-" + size
	case "ECDSA":
		if size == "" {
			size = "256"
		}
		value = "ECDSA-" + size
	case "Ed25519":
		value = "Ed25519"
	default:
		return nil
	}
	return []Result{iacResult(RuleClassicalKey, Kubernetes, "spec.privateKey.algorithm", value, ctx, "", line, scopes, "classical key algorithm")}
}

// kubeSecret extracts tls.crt (and only tls.crt) from a kubernetes.io/tls
// Secret. No other key is read, decoded or stored; tls.key in particular is
// never touched.
func kubeSecret(root *yaml.Node, ns, name string, an *Analysis) {
	if t, _ := str(root, "type"); t != "kubernetes.io/tls" {
		return
	}
	if k, v := mpath(root, "data", "tls.crt"); v != nil {
		s, ok := scalarOf(v)
		if !ok || len(s) > maxSecretCert*2 {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil || len(raw) > maxSecretCert {
			return
		}
		an.Secrets = append(an.Secrets, SecretCert{Namespace: ns, Name: name, Line: k.Line, PEM: raw})
		return
	}
	if k, v := mpath(root, "stringData", "tls.crt"); v != nil {
		if s, ok := scalarOf(v); ok && len(s) <= maxSecretCert {
			an.Secrets = append(an.Secrets, SecretCert{Namespace: ns, Name: name, Line: k.Line, PEM: []byte(s)})
		}
	}
}
