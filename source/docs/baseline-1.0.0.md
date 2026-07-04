# Version 1 Runtime Baseline

Observed on 2026-07-03 from the installed version 1.0.0 process while two name
watchers (`Antigravity.exe` and `Codex.exe`) were active:

| Metric | Value |
| --- | ---: |
| GUI executable | 129,536 bytes |
| Private memory | 52.7 MB |
| Working set | 85.8 MB |
| Handles | 837 |
| Threads | 19 |

This is an active-session baseline, not a clean idle measurement. It must not
be compared to a version 2 idle sample without that qualification. Version 2
benchmark output is generated under `artifacts/benchmark/`.

The 2026-07-03 Codex takeover sample for the merged source used 33.1 MB private
memory, 48.5 MB working set, 367 handles, and a 184,320-byte executable while
monitoring three packaged Codex network roles. This is also an active-session
sample; it is recorded for regression direction, not as a controlled benchmark.
After duplicate-launch protection, tray behavior, the expandable process view,
and the TCP closing-state risk filter were added on the same day, the source
executable measured 194,560 bytes; resource use was not re-baselined in that
pass.

The 2026-07-04 desktop benchmark before the final environment-isolation helper
measured `startupToWindowMs=249`, 25.84 MB private memory, 39.46 MB working set,
340 handles, and 11 threads for a 202,752-byte executable. The final executable
is 205,312 bytes. A repeated GUI benchmark for those last 2,560 bytes was
blocked by the Codex desktop usage limit; build, tests, package integrity, and
Antigravity integration were completed for the final executable.
