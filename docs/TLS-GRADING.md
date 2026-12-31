# SMRecon TLS grading methodology (v1)

SMRecon does **not** produce an SSL Labs score. SSL Labs runs a much wider battery (client simulations, protocol and cipher ordering, HTTP/2 and HSTS preload checks, ticket handling, many certificate and chain checks) and its grades are not reproducible from a handful of handshakes. Calling a result an "SSL Labs grade" would be false.

What SMRecon reports is its **own** scheme, `SMRecon TLS grade v1`, using category names (A+ to F) that the industry already understands. The rules below are the whole scheme; nothing is hidden.

## Two separate results

The configuration grade and the certificate grade are computed and reported separately, because a perfect configuration with an expired certificate is a different problem from a weak configuration with a perfect certificate.

### Configuration grade (max 6 points)

| Rule | Points | How it is tested |
| --- | --- | --- |
| TLS 1.2 offered | 1 | A handshake restricted to TLS 1.2 completes |
| TLS 1.3 offered | 1 | A handshake restricted to TLS 1.3 completes |
| TLS 1.0 refused | 1 | A handshake restricted to TLS 1.0 fails |
| TLS 1.1 refused | 1 | A handshake restricted to TLS 1.1 fails |
| No weak suite accepted | 1 | None of RC4-SHA, RC4-MD5, DES-CBC3-SHA, NULL-SHA, NULL-MD5, EXP-RC4-MD5 completes a TLS 1.2 handshake |
| HSTS sent | 1 | `Strict-Transport-Security` present on the HTTPS response |

| Points | 6 | 5 | 4 | 3 | 2 | 1 | 0 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Grade | A+ | A | B | C | D | E | F |

### Certificate grade (max 3 points)

| Rule | Points | How it is tested |
| --- | --- | --- |
| Chain and name validate | 1 | `ssl` verifies the certificate against the system trust store with `server_hostname` set |
| Certificate covers this hostname | 1 | The SAN list matches the host, including a single-label wildcard match |
| More than 30 days before expiry | 1 | `notAfter` minus now, in days |

| Points | 3 | 2 | 1 | 0 |
| --- | --- | --- | --- | --- |
| Grade | A | B | C | F |

## What the scheme does not do

- No client simulation matrix, no cipher ordering analysis, no HTTP/2 or TLS 1.3 0-RTT checks.
- No revocation checking (OCSP, CRL) and no certificate transparency log check.
- No HSTS preload list lookup; HSTS is graded on the header alone.
- No grading of key size or signature algorithm beyond what the system trust store accepts.

Every reason behind a grade is written into the report, rule by rule, so the result can be audited instead of trusted.
