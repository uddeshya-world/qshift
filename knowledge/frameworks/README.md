# Regulatory framework mappings

One YAML file per framework (`*.yaml`), embedded in the binary and loaded by
`internal/frameworks`. Schema and rules: see the package documentation there.
Every file needs an https `url`, a `checked` date and a verbatim `quote` per
control; nothing without a primary source belongs here. Non-YAML files in this
directory (like this one) are ignored by the loader.
