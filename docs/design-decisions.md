# Design decisions

| Decision | Why | Trade-off |
|----------|-----|-----------|
| **Splunk Enterprise (trial, then Free)** instead of Elastic or Wazuh | SPL is what most SOC job ads ask for; free licence is enough for one victim | Free licence has no alerting and a 500 MB/day cap |
| **Sysmon + native audit logs** (not only one) | Sysmon gives command lines, process access, registry and network context; native Security logs give authentication and account changes that Sysmon does not see | Two sources to correlate, more volume |
| **SwiftOnSecurity Sysmon config + one LSASS rule** | Well-known, readable community baseline. Its ProcessAccess section is empty, so the install script adds `TargetImage end with \lsass.exe` for the credential dumping detection | Extra Sysmon 10 volume from legitimate lsass access (filtered in the search) |
| **`renderXml = true` on every Windows input** | Field names match the Windows XML and the Sigma taxonomy (`TargetUserName`, `IpAddress`), so one pipeline maps Sigma to SPL | Raw events are larger than classic format |
| **Separate indexes** `wineventlog`, `sysmon`, `linux` | Faster searches, per-source retention, mirrors real SOC layouts | Searches must name the index |
| **UF runs as Local System** (`USE_LOCAL_SYSTEM=1`) | The default virtual account cannot read the Security and Sysmon channels without extra rights | In production you would use a least-privilege account in *Event Log Readers* |
| **Hand-written `.spl` and Sigma for each detection** | Sigma is the portable source of truth; the hand-written SPL adds what Sigma cannot express well (joins across event types, scoring, readable output tables) | Two versions to keep in sync, so CI checks that each Sigma rule has its `.spl` |
| **Custom pySigma pipeline** (`pipelines/soclab_splunk.yml`) | Adds `index=` and `source=` for this lab and maps `EventID` to `EventCode`, so converted searches run as-is | Lab-specific; another environment needs its own pipeline |
| **Sigma correlation rules** for brute force and discovery | Count / distinct-count over a time window is the real logic; a single-event rule would fire on every typo | Needs a backend with correlation support (pySigma Splunk backend has it) |
| **Brute force threshold 5 failures / 5 min** | Windows 11 locks accounts after 10 failures by default, so a noisy attacker stops before 10 | More false positives from users mistyping, mitigated by also showing the 4624 success |
| **ATT&CK v20 IDs** (T1685.005 for log clearing) | T1070.001 was revoked in ATT&CK v20; using current IDs keeps the Navigator layer and Sigma tag validation correct | Older blog posts and tools still say T1070.001, so the docs mention both |
| **Atomic tests selected by name**, not number | Atomic Red Team renumbers tests as new ones are added; names are stable | Longer commands |
| **Defender real-time protection off only in win11-victim** | Lets LSASS dumping and certutil downloads complete so every detection has full evidence; runs both with and without Defender are worth comparing | The VM is deliberately weak: isolated network and snapshots are mandatory |
