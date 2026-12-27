## Q-Shift March 2027 readiness

1 of 7 endpoints will be rejected by Chrome on 15 Mar 2027

Generated 2026-12-10 · qshift v1.2.3 · trust store: chrome root store · deadline: 2027-03-15

| Measure | Count |
| --- | ---: |
| FAIL | 1 |
| WARN | 1 |
| PASS | 3 |
| UNKNOWN | 1 |
| Could not probe | 1 |
| Hybrid PQ support | 3 of 7 |
| PQ ClientHello breaks | 1 |

| Target | Verdict | Reason | Fix | Renewal cutoff |
| --- | --- | --- | --- | --- |
| b-fail.example:443 | FAIL | every trusted path contains a P-256 CA key | reissue from a P-384 CA | 2026-06-15 |
| f-pqbreak.example:443 | PASS | clean | – | – |
| c-warn.example:443 | WARN | leaf expires before the deadline; P-256 CA present | renew from a P-384 CA | – |
| e-error.example:443 | ERROR | dial tcp 127.0.0.1:1: connect: refused, &#34;quoted&#34;, more | – | – |
| d-unknown.example:443 | UNKNOWN | chain did not verify | – | – |
| a-pass.example:443 | PASS | no P-256 CA on any trusted path | – | – |
| g-nomar.example:443 | – | – | – | – |
| h-nopqc.example:443 | PASS | – | – | – |
