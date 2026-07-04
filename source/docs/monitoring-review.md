# Monitoring Review

## Decision

Keep Ghost Lite's monitoring small and evidence-oriented. The Pro/free UI is
useful as a product reference, but copying its WebView2 shell, cards, charts, or
icon extraction would add startup and maintenance cost without improving the
core Antigravity coverage problem.

Ghost Lite should adopt the low-cost parts:

1. Make active process and proxy status visible on the first screen.
2. Keep the live log visible while actions are running.
3. Detect whether active target-family TCP traffic reaches the configured local
   proxy.
4. Warn when an active target-family process opens a direct external TCP
   connection.

## Pro/free Observations

The local Pro/free build presents process management as the primary page. It
shows an active-process count, a proxy-enabled status banner, managed-process
cards, and a live listener log. This is useful because the user can tell whether
the controller is monitoring, whether a proxy is configured, and whether recent
actions failed without opening a separate log file.

The same UI also carries costs that are not aligned with Ghost Lite:

- WebView2 startup and rendering overhead.
- Decorative process cards and icon extraction work.
- Multiple navigation pages before the core state is visible.
- More moving parts when diagnosing whether delay comes from the controller,
  Antigravity, or the upstream proxy.

## Ghost Lite Scope

Ghost Lite keeps one native WinForms screen and adds TCP coverage evidence to
the existing status band and log:

- `StatsListener` remains the source for Ghost core heartbeat and traffic
  counters.
- `TcpConnectionMonitor` samples Windows TCP owner-PID tables and filters only
  PIDs in the active target family.
- Packaged development tools use an explicit name/role scope instead of all
  descendants, so terminals and task runners do not contaminate coverage or
  direct-risk evidence.
- A connection to the configured upstream endpoint is classified as local-proxy
  coverage.
- A non-loopback remote endpoint from an active target-family PID is classified
  as direct external risk unless it is the configured upstream endpoint.

The TCP classifier is advisory. It is intended to reveal late coverage,
proxy-bypass behavior, and validation risk. It must not drive injection state by
itself.

## Priority

1. High: proxy TCP count and direct external count in the first-screen status.
2. High: one-time log lines with PID and endpoint when proxy coverage or direct
   risk is observed.
3. Medium: active process count remains visible without opening another page.
4. Low: per-process charts, icons, rich colors, and navigation pages.
