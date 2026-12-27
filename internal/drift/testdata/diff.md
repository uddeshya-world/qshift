## Q-Shift drift

2 added, 1 removed, 4 changed, 1 unchanged; 2 regressions, 2 improvements

Old: 2026-12-20 (qshift v1.0.0) · New: 2026-12-27 (qshift v1.0.0)

### Regressions (2)

| Target | Status | Field | Old | New | Detail |
| --- | --- | --- | --- | --- | --- |
| a-regress.example:443 | changed | verdict | PASS | FAIL | – |
| a-regress.example:443 | changed | hybridGroup:SecP256r1MLKEM768 | accepted | not accepted | lost hybrid group SecP256r1MLKEM768 |
| a-regress.example:443 | changed | tlsVersion | TLS 1.3 | TLS 1.2 | – |
| g-new-fail.example:443 | added | endpoint | – | FAIL | new endpoint is FAIL |

### Improvements (2)

| Target | Status | Field | Old | New | Detail |
| --- | --- | --- | --- | --- | --- |
| b-improve.example:443 | changed | verdict | FAIL | PASS | – |
| b-improve.example:443 | changed | hybridGroup:SecP256r1MLKEM768 | not accepted | accepted | gained hybrid group SecP256r1MLKEM768 |
| b-improve.example:443 | changed | hybridGroup:X25519MLKEM768 | not accepted | accepted | gained hybrid group X25519MLKEM768 |
| b-improve.example:443 | changed | tlsVersion | TLS 1.2 | TLS 1.3 | – |
| f-wasdown.example:443 | changed | verdict | ERROR | PASS | – |

### Other changes (3)

| Target | Status | Field | Old | New | Detail |
| --- | --- | --- | --- | --- | --- |
| d-renew.example:443 | changed | leaf.fingerprint | aa | bb | leaf certificate replaced (renewed) |
| d-renew.example:443 | changed | leaf.notAfter | 2027-09-01 | 2028-01-01 | – |
| d-renew.example:443 | changed | leaf.issuer | CA One | CA Two | – |
| e-removed.example:443 | removed | endpoint | PASS | – | endpoint no longer in report |
| h-evil.example:443 | added | endpoint | – | ERROR | new endpoint |

