# Sourceline attack-simulation lab

This directory contains a deliberately vulnerable application for a local,
controlled proof. It uses only the Python standard library, binds only to
loopback, uses an in-memory SQLite database, and contains fictional data.

Do not deploy it. Do not expose it to a network. Do not copy its patterns
into real applications.

Run the full proof from the repository root:

```bash
python examples/lab/run_simulation.py
```

See [`docs/attack-simulation.md`](../../docs/attack-simulation.md) for the
methodology and the limits of what the proof shows.
