# CWE selection (CWE Top 25 2026, CodeQL 1489a32, semgrep-rules a5ad171, opengrep-rules f1d2b56)

| Group | CWE | Rank | Name | Languages | CodeQL | semgrep-rules | opengrep-rules |
|---|---|---|---|---|---|---|---|
| K1-K3 | 79 | 1 | Improper Neutralization of Input During Web Page Generation | C#, Java, JavaScript/TypeScript, Python, Rust | 7 | 19 | 19 |
| K1-K3 | 78 | 2 | Improper Neutralization of Special Elements used in an OS Command | C#, Java, JavaScript/TypeScript, Python, Rust | 7 | 23 | 22 |
| K1-K3 | 89 | 3 | Improper Neutralization of Special Elements used in an SQL Command | C#, Java, JavaScript/TypeScript, Python, Rust | 5 | 23 | 23 |
| K1-K3 | 94 | 6 | Improper Control of Generation of Code | C#, Java, JavaScript/TypeScript, Python | 10 | 4 | 4 |
| K1-K3 | 22 | 7 | Improper Limitation of a Pathname to a Restricted Directory | C#, Java, JavaScript/TypeScript, Python, Rust | 5 | 4 | 4 |
| K1-K3 | 502 | 8 | Deserialization of Untrusted Data | Java, JavaScript/TypeScript, Python, Rust | 4 | 2 | 2 |
| K1-K3 | 918 | 13 | Server-Side Request Forgery | Java, JavaScript/TypeScript, Python, Rust | 4 | 10 | 9 |
| K4 | 90 | - | Improper Neutralization of Special Elements used in an LDAP Query | C#, Java, Python | 3 | 2 | 2 |
| K4 | 501 | - | Trust Boundary Violation | Java | 0 | 1 | 1 |
| K4 | 643 | - | Improper Neutralization of Data within XPath Expressions | C#, Java, JavaScript/TypeScript, Python | 4 | 2 | 2 |

## Excluded

- CWE-306 (rank 4) Missing Authentication for Critical Functionality: no taint rule with an untrusted source (K2/K3)
- CWE-284 (rank 5) Improper Access Control: MITRE mapping usage: Discouraged (Pillar)
- CWE-416 (rank 9) Use After Free: no taint rule with an untrusted source (K2/K3)
- CWE-862 (rank 10) Missing Authorization: no taint rule with an untrusted source (K2/K3)
- CWE-20 (rank 11) Improper Input Validation: MITRE mapping usage: Discouraged (Class)
- CWE-787 (rank 12) Out-of-bounds Write: no taint rule with an untrusted source (K2/K3)
- CWE-287 (rank 14) Improper Authentication: MITRE mapping usage: Discouraged (Class)
- CWE-434 (rank 15) Unrestricted Upload of File with Dangerous Type: no taint rule with an untrusted source (K2/K3)
- CWE-122 (rank 16) Heap-based Buffer Overflow: no taint rule with an untrusted source (K2/K3)
- CWE-288 (rank 17) Authentication Bypass Using an Alternate Path or Channel: no taint rule with an untrusted source (K2/K3)
- CWE-269 (rank 18) Improper Privilege Management: MITRE mapping usage: Discouraged (Class)
- CWE-121 (rank 19) Stack-based Buffer Overflow: no taint rule with an untrusted source (K2/K3)
- CWE-125 (rank 20) Out-of-bounds Read: no taint rule with an untrusted source (K2/K3)
- CWE-200 (rank 21) Exposure of Sensitive Information to an Unauthorized Actor: MITRE mapping usage: Discouraged (Class)
- CWE-863 (rank 22) Incorrect Authorization: no taint rule with an untrusted source (K2/K3)
- CWE-693 (rank 23) Protection Mechanism Failure: MITRE mapping usage: Discouraged (Pillar)
- CWE-77 (rank 24) Improper Neutralization of Special Elements used in a Command: no taint rule with an untrusted source (K2/K3)
- CWE-98 (rank 25) Improper Control of Filename for Include/Require Statement in PHP Program: no taint rule with an untrusted source (K2/K3)
- CWE-327 (benchmark) Use of a Broken or Risky Cryptographic Algorithm: benchmark (crypto): no taint rule (K2)
- CWE-328 (benchmark) Use of Weak Hash: benchmark (hash): no taint rule (K2)
- CWE-330 (benchmark) Use of Insufficiently Random Values: benchmark (weakrand): no taint rule (K2)
- CWE-614 (benchmark) Sensitive Cookie in HTTPS Session Without 'Secure' Attribute: benchmark (securecookie): no taint rule (K2)

## CodeQL queries per CWE

- CWE-79: C#: cs/web/xss; Java: java/xss; JavaScript/TypeScript: js/html-constructed-from-input, js/reflected-xss, js/xss; Python: py/reflective-xss; Rust: rust/xss
- CWE-78: C#: cs/command-line-injection; Java: java/command-line-injection; JavaScript/TypeScript: js/command-line-injection, js/second-order-command-line-injection, js/shell-command-constructed-from-input; Python: py/command-line-injection; Rust: rust/command-line-injection
- CWE-89: C#: cs/sql-injection; Java: java/sql-injection; JavaScript/TypeScript: js/sql-injection; Python: py/sql-injection; Rust: rust/sql-injection
- CWE-94: C#: cs/code-injection; Java: java/groovy-injection, java/insecure-bean-validation, java/jexl-expression-injection, java/mvel-expression-injection, java/server-side-template-injection, java/spel-expression-injection; JavaScript/TypeScript: js/code-injection, js/unsafe-dynamic-method-access; Python: py/code-injection
- CWE-22: C#: cs/path-injection; Java: java/path-injection; JavaScript/TypeScript: js/path-injection; Python: py/path-injection; Rust: rust/path-injection
- CWE-502: Java: java/unsafe-deserialization; JavaScript/TypeScript: js/unsafe-deserialization; Python: py/unsafe-deserialization; Rust: rust/unsafe-deserialization
- CWE-918: Java: java/ssrf; JavaScript/TypeScript: js/request-forgery; Python: py/full-ssrf; Rust: rust/request-forgery
- CWE-90: C#: cs/ldap-injection; Java: java/ldap-injection; Python: py/ldap-injection
- CWE-501: 
- CWE-643: C#: cs/xml/xpath-injection; Java: java/xml/xpath-injection; JavaScript/TypeScript: js/xpath-injection; Python: py/xpath-injection
