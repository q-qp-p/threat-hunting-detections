# Splunk — macOS-Specific Attacker Techniques

## Query 1: Gatekeeper Bypass via Quarantine Attribute Removal

Hunt for `xattr` invocations removing the `com.apple.quarantine` extended attribute from files. Covers both the targeted `-d` (delete specific attribute) and the broad `-c` (clear all attributes) flag, which is functionally equivalent for bypassing Gatekeeper. Requires both the delete flag and the quarantine attribute string to appear together, preventing false positives from `xattr -w` (write) and other non-removal operations. Known MDM deployment tools, package managers, and macOS automation services are excluded by parent process. Results are tagged with a risk tier based on the target file path to surface the highest-priority hits first.

```spl
index=<your_index> sourcetype=<your_macos_sourcetype>
(Image="*/xattr" OR process_name="xattr")
(CommandLine="*com.apple.quarantine*" OR CommandLine="* -c *")
NOT CommandLine="* -w *"
NOT (CommandLine="*-r*" AND CommandLine="*/Applications/*")
NOT (ParentImage IN ("*/jamf", "*/jamfagent", "*/munki", "*/puppet", "*/chef", "*/ansible", "*/mdmclient", "*/installd", "*/restarter") OR ParentBaseFileName="com.apple.foundation.UserScriptService")
| eval TargetRisk=case(
    match(CommandLine, "(?i)/Downloads/|/tmp/|/var/folders/|/var/tmp/|/Desktop/"), "HIGH",
    match(CommandLine, "(?i)Dropbox|iCloud|Google.Drive|OneDrive|Box"), "HIGH",
    match(CommandLine, "(?i)/Applications/"), "LOW",
    true(), "MEDIUM"
)
| table _time, host, user, Image, CommandLine, ParentImage, TargetRisk
| sort TargetRisk, - _time
```

---

## Query 2: TCC Database Access by Unexpected Processes

Hunt for processes accessing the TCC SQLite databases outside of `tccd` and known system processes. Covers both the user-level and system-level database paths. Most relevant for legacy environments or endpoints with SIP disabled — on modern macOS with SIP enabled direct database writes are blocked at the kernel level, but any hits should be treated as critical.

```spl
index=<your_index> sourcetype=<your_macos_sourcetype>
(CommandLine="*Library/Application Support/com.apple.TCC/TCC.db*")
NOT (Image="*/tccd" OR Image="*/trustd" OR process_name="tccd" OR process_name="trustd")
| table _time, host, user, Image, CommandLine, ParentImage
| sort - _time
```

---

## Query 3: Dylib Written to Sensitive Paths

Hunt for new `.dylib` files written to `/usr/local/lib/`. This path sits outside application bundles and is writable by root — a dylib appearing here from an unexpected process is a strong indicator of dylib staging for hijacking. File write events in this location by anything other than known package managers or EDR agents warrant investigation.

```spl
index=<your_index> sourcetype=<your_macos_sourcetype>
(file_path="*.dylib" OR TargetFilename="*.dylib")
(file_path="*/usr/local/lib/*" OR TargetFilename="*/usr/local/lib/*")
| table _time, host, user, file_path, TargetFilename, Image, process_name
| sort - _time
```

---

## Query 4: DYLD Injection Environment Variables Set at Process Launch

Hunt for processes launched with `DYLD_INSERT_LIBRARIES` or `DYLD_LIBRARY_PATH` referenced in their command line. These environment variables force dylib injection at runtime. Legitimate use is limited to developer profiling and local debugging workflows — any occurrence on non-developer endpoints is high confidence.

```spl
index=<your_index> sourcetype=<your_macos_sourcetype>
(CommandLine="*DYLD_INSERT_LIBRARIES*" OR CommandLine="*DYLD_LIBRARY_PATH*")
NOT (CommandLine="*launchctl getenv DYLD_*" OR CommandLine="*launchctl unsetenv DYLD_*")
NOT CommandLine="*simctl spawn*launchctl setenv DYLD_*"
NOT CommandLine="*/.claude/shell-snapshots/snapshot-zsh-*"
NOT (ParentImage="*/launchd_sim" OR ParentImage="*/T3 Code (Beta)" OR ParentImage="*/osx-arm64" OR ParentBaseFileName IN ("launchd_sim", "T3 Code (Beta)", "osx-arm64"))
NOT (Image="/opt/homebrew/Caskroom/claude-code/*/claude" OR Image="/usr/local/Caskroom/claude-code/*/claude")
| table _time, host, user, Image, process_name, CommandLine, ParentImage
| sort - _time
```

---

## Notes

- Adjust `index` and `sourcetype` values to match your environment. macOS endpoint telemetry sourcetypes vary significantly by EDR and log forwarding configuration — common examples include `crowdstrike:events:sensor`, `ms:defender:atp`, `jamf:pro`, and custom sourcetypes depending on your SIEM integration
- Field names (`Image`, `CommandLine`, `ParentImage`, `ParentBaseFileName`, `file_path`, `TargetFilename`) may vary by sourcetype and data normalization — adjust to match your data model. If using the Splunk Common Information Model (CIM), map to `process`, `process_exec`, and `filesystem` data models as appropriate
- Query 1 covers both the targeted `-d com.apple.quarantine` removal and the broader `-c` clear-all flag. The `NOT CommandLine="* -w *"` exclusion prevents false positives from `xattr -w` write operations. The `NOT (CommandLine="*-r*" AND CommandLine="*/Applications/*")` exclusion removes MDM deployment noise where package managers recursively strip quarantine from app bundles in `/Applications/`
- Query 1 tags each result with a `TargetRisk` field. `HIGH` — target path is `~/Downloads/`, `/tmp/`, `/var/folders/`, `/Desktop/`, or a cloud sync directory (Dropbox, iCloud, Google Drive, OneDrive, Box). `LOW` — target path is `/Applications/`. `MEDIUM` — everything else, including events with no recognizable file path in the command line. When triaging `MEDIUM` results, prioritize any where the parent process is an interactive shell (`bash`, `zsh`, `sh`)
- Query 1 parent exclusions may need to be extended for your environment. If additional package managers or deployment tooling generate noise, add them to the `NOT ParentImage IN (...)` filter. `ParentBaseFileName` is used for `com.apple.foundation.UserScriptService` because it may appear without a consistent full path depending on your data source — verify which field is populated in your telemetry Parent exclusions match the end of the full image path (`*/name`) so a similarly named binary cannot slip through. `node` and the JavaScript package manager launchers (`pnpm`, `npm`) are intentionally not excluded: they execute arbitrary JavaScript and Node-based payloads are common in macOS intrusions, so on developer endpoints expect some `xattr` hits from Node tooling and scope by device group rather than excluding the parent.
- Query 2 is most actionable on endpoints running macOS Catalina or earlier, or any endpoint where SIP has been disabled. On modern macOS with SIP enabled, direct database writes are blocked — any hit represents either a misconfigured endpoint or an exploited TCC management entitlement and warrants immediate escalation
- Query 2 will produce hits in environments running AI coding assistants (GitHub Copilot MCP, Claude Code CLI, and similar tools). The pattern appears as an AI tool process (`Claude`, `node`, or similar) spawning `zsh`, which calls `perl` or `sqlite3` to read TCC state — typically a TCC permission enumeration performed as part of a dev task. On modern macOS with SIP enabled these hits are always reads; confirm by reviewing the `CommandLine` field for `SELECT` statements. If the parent chain is an AI dev tool → shell → sqlite3 with only SELECT queries present, treat as low concern and baseline accordingly for your environment
- Query 3 scope is intentionally narrow — `/usr/local/lib/` only. Application bundle paths (`/Frameworks/`, `/PlugIns/`, `/Library/Application Support/`) generate extreme volume from app updates, installers, and package managers with no meaningful signal improvement. Field names (`file_path` vs `TargetFilename`) differ by sourcetype — the query covers both common patterns; verify which field your sourcetype populates
- Query 4 is very high fidelity on non-developer endpoints. On developer machines, `DYLD_INSERT_LIBRARIES` may appear in profiling or debugging workflows — consider excluding known developer hosts by name or asset group if noise is a concern. Expected parent processes in developer environments include `node` and tools that use DYLD injection for shell integration; hits from these parents on developer endpoints are low concern
- Query 4 excludes `launchctl getenv DYLD_*` and `launchctl unsetenv DYLD_*` via `NOT (CommandLine="*launchctl getenv DYLD_*" OR CommandLine="*launchctl unsetenv DYLD_*")`. Both patterns are generated by Xcode's iOS Simulator and Expo/React Native tooling — `getenv` is a read, `unsetenv` is Expo cleaning up its own injection after a simulator session. Neither represents malicious activity.
- Query 4 also excludes `NOT CommandLine="*simctl spawn*launchctl setenv DYLD_*"`. The Expo/simctl DYLD injection chain generates events at multiple levels of the process chain — `xcrun`, `bash`, and `simctl` directly can all appear as the executing process. Parent exclusions catch the direct simctl calls; this CommandLine exclusion catches the wrapper layers above them.
- Query 4 excludes the Claude Code CLI Homebrew binary via `NOT (Image="/opt/homebrew/Caskroom/claude-code/*/claude" OR Image="/usr/local/Caskroom/claude-code/*/claude")`. Claude Code spawns child processes that inherit DYLD environment variables from its shell integration. The exclusion is scoped to the Caskroom installation path rather than any process named `claude`, so a malicious binary using that name in a different location will still surface The match is anchored to the Homebrew Caskroom paths (`/opt/homebrew` for Apple silicon and `/usr/local` for Intel), so a binary placed at a lookalike path elsewhere will still surface.
- Query 4 excludes four additional parent processes common in developer environments. `launchd_sim` — the iOS Simulator's launchd; parent of `simctl`-driven `launchctl setenv DYLD_INSERT_LIBRARIES` calls used by Expo and React Native tooling to inject capability-loader libraries into the simulator environment. `T3 Code (Beta)` — the T3/Expo development tool that orchestrates simulator device hub processes. `osx-arm64` — ARM64 macOS installer binary; generates `DYLD_LIBRARY_PATH` hits via `sed` patching installer shell scripts to set library paths relative to the install location. `claude` as a parent is intentionally NOT excluded by parent name — a malicious binary could be named `claude` to blend in, so any DYLD activity with `claude` as parent that does not match the shell snapshot pattern should remain visible. The Claude Code shell integration pattern is excluded by CommandLine instead: `NOT CommandLine="*/.claude/shell-snapshots/snapshot-zsh-*"` matches the specific zsh shell snapshot mechanism Claude Code uses. Any DYLD activity from a `claude` parent that does not match this CommandLine pattern will still surface. The query covers both `ParentImage` (full path) and `ParentBaseFileName` (base name only) since field population varies by sourcetype. Extend the exclusion list as additional developer tooling is identified in your environment
- Queries 3 and 4 are most impactful when correlated — a new `.dylib` written to `/usr/local/lib/` followed by a process launch with `DYLD_INSERT_LIBRARIES` set is a strong combined indicator of active dylib hijacking
- `ParentImage` is included in all process creation queries — unexpected parents such as browsers, mail clients, or scripting engines significantly increase confidence in any hit

---

## Limitations

- **Query 2 — scope.** The query matches processes whose command line references a TCC database path. It does not see a process opening the database without the path appearing in its command line (for example, a script that builds the path internally). On macOS with SIP enabled, direct writes are blocked and hits are mostly reads, so the query is most useful on legacy endpoints or hosts with SIP disabled. It does not detect trusted-application abuse of TCC, where code runs inside a process that already holds TCC permissions and no database access occurs. The `tccd` and `trustd` exclusions reduce noise but do not imply those processes are safe — the highest-impact bypasses operate through trusted system processes and applications, which this query cannot see. A `sqlite3` hit is best read as reconnaissance (reads reveal which applications hold Full Disk Access) or legacy tampering, since normal permission changes go through System Settings, `tccutil`, or MDM profiles.
- **Query 3 — recall.** Coverage is intentionally limited to `/usr/local/lib/`. Dylibs staged in user-writable locations (for example `~/Library`, `/tmp`, `/Users/Shared`), inside application bundles, or in paths referenced by application runpath entries are not covered. A clean result means no dylib was written to that one path, not that no dylib staging occurred.
- **Query 4 — command line only.** Detection is based on the process command line, so it sees `DYLD_INSERT_LIBRARIES` and `DYLD_LIBRARY_PATH` only when supplied inline (`VAR=value <command>`, `env VAR=value <command>`, `launchctl setenv`, or an export inside a `-c` command string). Variables exported earlier in an interactive shell session and inherited by later child processes, set through an application's `LSEnvironment` Info.plist key, or set through a launchd plist `EnvironmentVariables` key do not appear in the command line and will not match. Hardened-runtime and SIP-protected binaries also ignore DYLD variables unless they carry the `com.apple.security.cs.allow-dyld-environment-variables` entitlement, so this technique mainly applies to non-hardened third-party binaries.
- **Not covered by this package.** Unsigned dylibs loaded by Apple-signed processes (the highest-confidence signal described in the hunt document) require module load telemetry, and TCC abuse through trusted applications has no standalone detection. Both are best addressed with image load telemetry and correlation with the queries above.
