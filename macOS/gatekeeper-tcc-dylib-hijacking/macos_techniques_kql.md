# macOS-Specific Attacker Techniques — Microsoft Defender (KQL)

**Author:** dcrowder252
**Date:** 2026/12/11
**MITRE ATT&CK:** T1553.001, T1548.006, T1574.004
**Reference:** https://attack.mitre.org/techniques/T1553/001/

---

## Query 1 — Gatekeeper Bypass via Quarantine Attribute Removal

Hunt for `xattr` invocations removing the `com.apple.quarantine` extended attribute from files. Covers both the targeted `-d` (delete specific attribute) and the broad `-c` (clear all attributes) flag, which is functionally equivalent for bypassing Gatekeeper. Known MDM deployment tools, package managers, and macOS automation services are excluded by parent process. Results are tagged with a risk tier based on the target file path to surface the highest-priority hits first.

```kql
let MacDevices = DeviceInfo
    | where OSPlatform =~ "macOS"
    | distinct DeviceId;
DeviceProcessEvents
| where DeviceId in (MacDevices)
| where FileName =~ "xattr"
| where ProcessCommandLine matches regex @"(\s-[a-zA-Z]*d[a-zA-Z]*\s.*com\.apple\.quarantine|com\.apple\.quarantine.*\s-[a-zA-Z]*d|\s-c\s)"
| where ProcessCommandLine !matches regex @"\s-w\s"
| where ProcessCommandLine !matches regex @"(?i)\s-[a-zA-Z]*r[a-zA-Z]*\s.*/Applications/"
| where InitiatingProcessFileName !in~ ("jamf", "jamfagent", "munki", "puppet", "chef", "ansible", "mdmclient", "installd", "restarter", "com.apple.foundation.UserScriptService")
| extend TargetRisk = case(
    ProcessCommandLine matches regex @"(?i)(/Downloads/|/tmp/|/var/folders/|/var/tmp/|/Desktop/)", "HIGH",
    ProcessCommandLine matches regex @"(?i)(Dropbox|iCloud|Google Drive|OneDrive|Box)", "HIGH",
    ProcessCommandLine matches regex @"(?i)/Applications/", "LOW",
    "MEDIUM")
| extend RiskOrder = case(TargetRisk == "HIGH", 1, TargetRisk == "MEDIUM", 2, 3)
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, TargetRisk, RiskOrder
| sort by RiskOrder asc, Timestamp desc
| project-away RiskOrder
```

---

## Query 2 — TCC Database Access by Unexpected Processes

Hunt for processes referencing the TCC SQLite databases outside of `tccd` and known system processes. Covers both the user-level and system-level database paths. Most relevant for legacy environments or endpoints with SIP disabled — on modern macOS with SIP enabled this activity will be blocked at the kernel level, but any hits should be treated as critical.

```kql
let MacDevices = DeviceInfo
    | where OSPlatform =~ "macOS"
    | distinct DeviceId;
DeviceProcessEvents
| where DeviceId in (MacDevices)
| where ProcessCommandLine matches regex @"(?i)Library/Application Support/com\.apple\.TCC/TCC\.db"
| where not(FolderPath endswith "/tccd")
| where not(FolderPath endswith "/trustd")
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp desc
```

---

## Query 3 — Dylib Written to Sensitive Paths

Hunt for new `.dylib` files written to `/usr/local/lib/`. This path sits outside application bundles and is writable by root — a dylib appearing here from an unexpected process is a strong indicator of dylib staging for hijacking. File write events in this location by anything other than known package managers or EDR agents warrant investigation.

```kql
let MacDevices = DeviceInfo
    | where OSPlatform =~ "macOS"
    | distinct DeviceId;
DeviceFileEvents
| where DeviceId in (MacDevices)
| where ActionType in ("FileCreated", "FileModified")
| where FileName endswith ".dylib"
| where FolderPath contains "/usr/local/lib/"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FolderPath, FileName, InitiatingProcessFolderPath, InitiatingProcessFileName
| sort by Timestamp desc
```

---

## Query 4 — DYLD Injection Environment Variables Set at Process Launch

Hunt for processes launched with `DYLD_INSERT_LIBRARIES` or `DYLD_LIBRARY_PATH` referenced in their command line. These environment variables force dylib injection at runtime and are not used in legitimate production software. Any occurrence outside of established developer tooling or on non-developer endpoints is high confidence.

```kql
let MacDevices = DeviceInfo
    | where OSPlatform =~ "macOS"
    | distinct DeviceId;
DeviceProcessEvents
| where DeviceId in (MacDevices)
| where ProcessCommandLine matches regex @"(?i)(DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH)"
| where ProcessCommandLine !matches regex @"(?i)launchctl\s+(getenv|unsetenv)\s+DYLD_"
| where ProcessCommandLine !matches regex @"(?i)simctl\s+spawn\s+.*launchctl\s+setenv\s+DYLD_"
| where ProcessCommandLine !matches regex @"(?i)\.claude/shell-snapshots/snapshot-zsh-"
| where InitiatingProcessFileName !in~ ("launchd_sim", "T3 Code (Beta)", "osx-arm64")
| where not(FolderPath matches regex @"(?i)^(/opt/homebrew|/usr/local)/Caskroom/claude-code/[^/]+/claude$")
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp desc
```

---

## Notes

- Written for Microsoft Defender Advanced Hunting (KQL) against macOS endpoints onboarded to MDE. Each query begins with a `let MacDevices` filter against `DeviceInfo` so results are scoped to macOS, mirroring the `event_platform=Mac` scoping in the CrowdStrike version
- Field mapping from the CrowdStrike version: `ImageFileName` → `FolderPath` (full path of the process image), `ParentBaseFileName` → `InitiatingProcessFileName`, `CommandLine` → `ProcessCommandLine`, `UserName` → `AccountName`. Query 3 uses `DeviceFileEvents` in place of CrowdStrike's `MachOFileWritten`, so `InitiatingProcess*` fields identify the writing process
- The exclusion logic in all four queries is ported from the CrowdStrike and Splunk versions. Validate hit volume in your tenant and adjust exclusions before alerting
- Query 1 requires either the delete flag (`-d`) together with `com.apple.quarantine`, or the clear-all flag (`-c`), which removes quarantine alongside all other extended attributes. The `-w` exclusion removes write operations. The `-r` plus `/Applications/` exclusion removes MDM deployment noise where package managers recursively strip quarantine from app bundles
- Query 1 tags each result with a `TargetRisk` field. `HIGH` — target path is `~/Downloads/`, `/tmp/`, `/var/folders/`, `/Desktop/`, or a cloud sync directory (Dropbox, iCloud, Google Drive, OneDrive, Box). `LOW` — target path is `/Applications/`. `MEDIUM` — everything else, including events with no recognizable file path in the command line. Results sort `HIGH` first. When triaging `MEDIUM` results, prioritize any where the parent process is an interactive shell (`bash`, `zsh`, `sh`)
- Query 1 parent exclusions are exact, case-insensitive matches on the process file name, so a similarly named binary cannot slip through. `node` and the JavaScript package manager launchers (`pnpm`, `npm`) are intentionally not excluded: they execute arbitrary JavaScript and Node-based payloads are common in macOS intrusions, so on developer endpoints expect some `xattr` hits from Node tooling and scope by device group rather than excluding the parent. Extend the list if additional package managers or deployment tooling generate noise — parent context is a more reliable boundary than path exclusions
- Query 2 is most actionable on endpoints running macOS Catalina or earlier, or any endpoint where SIP has been disabled. On modern macOS with SIP enabled, direct writes to TCC.db are blocked at the kernel level — any write hit indicates an unusual configuration or an exploited TCC management entitlement and should be escalated immediately
- Query 2 will produce hits in environments running AI coding assistants (GitHub Copilot MCP, Claude Code CLI, and similar tools). The pattern appears as an AI tool process spawning `zsh`, which calls `perl` or `sqlite3` to read TCC state — typically a TCC permission enumeration performed as part of a dev task. On modern macOS with SIP enabled these hits are reads; confirm by reviewing `ProcessCommandLine` for `SELECT` statements. If the parent chain is an AI dev tool → shell → sqlite3 with only SELECT queries present, treat as low concern and baseline accordingly
- Query 3 scope is intentionally narrow — `/usr/local/lib/` only. Application bundle paths (`/Frameworks/`, `/PlugIns/`, `/Library/Application Support/`) generate extreme volume from app updates, installers, and package managers with no meaningful signal improvement. Verify which `ActionType` values your tenant populates for macOS file events
- Query 4 is very high fidelity on non-developer endpoints. On developer endpoints, `DYLD_INSERT_LIBRARIES` may appear in profiling or debugging workflows — consider excluding known developer hosts by device group if noise is a concern
- Query 4 excludes `launchctl getenv DYLD_*` and `launchctl unsetenv DYLD_*`, and the `simctl spawn ... launchctl setenv DYLD_*` pattern. All three are generated by Xcode's iOS Simulator and Expo/React Native tooling. `getenv` is a read, `unsetenv` and `setenv` are Expo managing its own capability-loader injection into the simulator environment. The `simctl spawn` exclusion is CommandLine-based because the chain generates events at several levels (`xcrun`, `bash`, `simctl`) and parent exclusions alone do not catch the wrapper layers
- Query 4 excludes three parent processes common in developer environments: `launchd_sim` (iOS Simulator launchd), `T3 Code (Beta)` (T3/Expo development tool orchestrating simulator device hub processes), and `osx-arm64` (ARM64 macOS installer binary that patches installer shell scripts to set `DYLD_LIBRARY_PATH`)
- Query 4 deliberately does NOT exclude `claude` as a parent process by name — a malicious binary could be named `claude` to blend in. The Claude Code shell integration is excluded by its specific command-line pattern (`.claude/shell-snapshots/snapshot-zsh-`), and the Claude Code CLI binary is excluded only at its Homebrew Caskroom install path (`/Caskroom/claude-code/<version>/claude`). Any DYLD activity from a `claude` parent that does not match those patterns still surfaces The match is anchored to the Homebrew Caskroom paths (`/opt/homebrew` for Apple silicon and `/usr/local` for Intel), so a binary placed at a lookalike path elsewhere will still surface.
- Queries 3 and 4 are most impactful when correlated — a new `.dylib` written to `/usr/local/lib/` followed by a process launch with `DYLD_INSERT_LIBRARIES` set is a strong combined indicator of active dylib hijacking
- `InitiatingProcessFileName` is included in all process creation queries — unexpected parents such as browsers, mail clients, or scripting engines significantly increase confidence in any hit

---

## Limitations

- **Query 2 — scope.** The query matches processes whose command line references a TCC database path. It does not see a process opening the database without the path appearing in its command line (for example, a script that builds the path internally). On macOS with SIP enabled, direct writes are blocked and hits are mostly reads, so the query is most useful on legacy endpoints or hosts with SIP disabled. It does not detect trusted-application abuse of TCC, where code runs inside a process that already holds TCC permissions and no database access occurs. The `tccd` and `trustd` exclusions reduce noise but do not imply those processes are safe — the highest-impact bypasses operate through trusted system processes and applications, which this query cannot see. A `sqlite3` hit is best read as reconnaissance (reads reveal which applications hold Full Disk Access) or legacy tampering, since normal permission changes go through System Settings, `tccutil`, or MDM profiles.
- **Query 3 — recall.** Coverage is intentionally limited to `/usr/local/lib/`. Dylibs staged in user-writable locations (for example `~/Library`, `/tmp`, `/Users/Shared`), inside application bundles, or in paths referenced by application runpath entries are not covered. A clean result means no dylib was written to that one path, not that no dylib staging occurred.
- **Query 4 — command line only.** Detection is based on the process command line, so it sees `DYLD_INSERT_LIBRARIES` and `DYLD_LIBRARY_PATH` only when supplied inline (`VAR=value <command>`, `env VAR=value <command>`, `launchctl setenv`, or an export inside a `-c` command string). Variables exported earlier in an interactive shell session and inherited by later child processes, set through an application's `LSEnvironment` Info.plist key, or set through a launchd plist `EnvironmentVariables` key do not appear in the command line and will not match. Hardened-runtime and SIP-protected binaries also ignore DYLD variables unless they carry the `com.apple.security.cs.allow-dyld-environment-variables` entitlement, so this technique mainly applies to non-hardened third-party binaries.
- **Not covered by this package.** Unsigned dylibs loaded by Apple-signed processes (the highest-confidence signal described in the hunt document) require module load telemetry, and TCC abuse through trusted applications has no standalone detection. Both are best addressed with image load telemetry and correlation with the queries above.
