# Local attack simulation

This is a controlled proof that three vulnerabilities Sourceline reports
statically are also exploitable in the deliberately vulnerable lab app.
It is **not** an attack on any external site, and it is **not** DAST:
Sourceline still only analyses source code. The HTTP requests exist solely
to demonstrate, against our own localhost lab, that the flagged code paths
really are reachable and unsafe.

Training applications such as OWASP Juice Shop, PyGoat, or DVWA are the
usual inspiration for this kind of exercise. Sourceline cannot scan a
running website, so the equivalent honest proof is to run a small
intentionally vulnerable Python app locally, send benign proof payloads to
it, and correlate each successful payload with the Sourceline finding for
the same code.

## Safety boundaries

- The lab uses only the Python standard library.
- It binds only to loopback. `make_server()` refuses non-loopback hosts,
  and the simulation starts it on `127.0.0.1` with an ephemeral port.
- The login database is SQLite in memory and is recreated per request.
- All data is fictional, including the lab-only secret marker.
- The payloads are proof markers: a reflected script tag that only sets a
  local variable, a SQL comment that bypasses the lab login, and a
  traversal to the lab's own fictional secret file.
- No external host is contacted.

Do not deploy the lab, expose it to a network, or copy its patterns into
real applications.

## Methodology

1. Start `examples/lab/app.py` in-process on `127.0.0.1`, ephemeral port.
2. Run negative/positive controls first:
   - a wrong password without a payload is denied;
   - the intended public file is served normally.
3. Send three benign payloads:
   - reflected XSS through `/greet?name=...`;
   - SQL injection login bypass through `/login?username=admin' --`;
   - path traversal through `/download?file=../secret.txt`.
4. Analyse `examples/lab/app.py` with Sourceline.
5. Correlate each successful payload with the finding whose rule and sink
   match the exploited code path.

## Reproduce it

From the repository root:

```bash
python examples/lab/run_simulation.py
python -m unittest tests.test_attack_simulation -v
python -m sourceline_sast examples/lab/app.py --no-config
```

The scan command exits with code `1` because it finds the three intended
high-severity vulnerabilities. The simulation script exits with code `0`
only when both controls behave normally and all three attacks correlate
with findings.

## Recorded result

Recorded locally on 2026-12-21 with Python 3.12.3 and Sourceline 0.2.0.
The ephemeral port will differ on every run.

```text
Sourceline local attack simulation
Target: http://127.0.0.1:36253 (loopback only, ephemeral port)
Controls: wrong password denied=True, public file served=True

[SUCCESS] Reflected XSS
  payload: <script>window.__sourceline_lab_xss=1</script>
  evidence: script marker reflected unescaped in HTML
  Sourceline: SL-XSS-001 CWE-79 examples/lab/app.py:47 sink=return response
  correlated: True
[SUCCESS] SQL injection login bypass
  payload: admin' --
  evidence: wrong password accepted after SQL comment payload
  Sourceline: SL-SQL-001 CWE-89 examples/lab/app.py:68 sink=execute()
  correlated: True
[SUCCESS] Path traversal
  payload: ../secret.txt
  evidence: fictional lab secret read outside public/
  Sourceline: SL-PATH-001 CWE-22 examples/lab/app.py:80 sink=open()
  correlated: True

Result: 3/3 local attacks correlated with Sourceline findings
```

![Local attack simulation output](assets/attack-simulation.svg)

The capture is generated from a real run by
`python tools/generate_demo_assets.py`.

## What this proves, and what it does not

It proves that, for these three deliberately planted code paths:

- the vulnerability is reachable at runtime in the lab;
- the benign payload succeeds against the local app;
- Sourceline statically reports the corresponding rule at the vulnerable
  sink line.

It does not prove that Sourceline finds every XSS, SQL injection, or path
traversal in arbitrary applications. It is not a DAST result, not a test
against Juice Shop/PyGoat/DVWA, and not evidence about any third-party
site. The automated tests in `tests/test_attack_simulation.py` keep the
correlation reproducible without external network access.
