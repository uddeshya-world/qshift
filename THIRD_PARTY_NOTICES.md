# Third-party notices

qshift is licensed under Apache-2.0 (see `LICENSE`). The binary statically
links the following third-party modules. Their licenses apply to their own code.

## MPL-2.0

| Module | Version | License | Upstream source |
|---|---|---|---|
| `github.com/hashicorp/hcl/v2` | v2.25.0 | MPL-2.0 | https://github.com/hashicorp/hcl/tree/v2.25.0 |

`hcl/v2` (package `hclsyntax` and its dependencies) is used unmodified, as a
Go module dependency, to parse Terraform files in `qshift scan`. The source code
of this exact version is available at the URL above, and the full license text
is at https://github.com/hashicorp/hcl/blob/v2.25.0/LICENSE and
https://www.mozilla.org/en-US/MPL/2.0/. qshift's own files are not
MPL-licensed: MPL-2.0 is file-level, and no HCL source file is modified or
copied into this repository.

## Other modules

| Module | Version | License | Upstream |
|---|---|---|---|
| `github.com/spf13/cobra`, `github.com/spf13/pflag` | v1.10.2, v1.0.9 | Apache-2.0, BSD-3-Clause | https://github.com/spf13/cobra, https://github.com/spf13/pflag |
| `go.yaml.in/yaml/v3` | v3.0.6 | MIT and Apache-2.0 | https://github.com/yaml/go-yaml |
| `github.com/zclconf/go-cty` | v1.19.0 | MIT | https://github.com/zclconf/go-cty |
| `github.com/apparentlymart/go-textseg/v17` | v17.0.1 | MIT | https://github.com/apparentlymart/go-textseg |
| `github.com/agext/levenshtein` | v1.2.1 | Apache-2.0 | https://github.com/agext/levenshtein |
| `github.com/mitchellh/go-wordwrap` | v1.0.1 | MIT | https://github.com/mitchellh/go-wordwrap |
| `golang.org/x/text` | v0.31.0 | BSD-3-Clause | https://go.googlesource.com/text |

The list matches `go version -m` of the release binary. Test-only modules (the
CycloneDX JSON-schema validator) are not linked into it.

## Landing page font

`site/fonts/bricolage-grotesque-latin.woff2` is Bricolage Grotesque
(Copyright 2022 The Bricolage Grotesque Project Authors,
https://github.com/ateliertriay/bricolage), used unmodified under the SIL Open
Font License 1.1 (`site/fonts/OFL.txt`). It is part of the landing page only,
not the binary.
