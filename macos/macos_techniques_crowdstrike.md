# CrowdStrike LogScale — macOS-Specific Attacker Techniques

## Query 1: Gatekeeper Bypass via Quarantine Attribute Removal

Hunt for `xattr` invocations removing the `com.apple.quarantine` extended attribute from files. Covers both the targeted `-d` (delete specific attribute) and the broad `-c` (clear all attributes) flag, which is functionally equivalent for bypassing Gatekeeper. Requires both the delete flag and the quarantine attribute string to appear together, preventing false positives from `xattr -w` (write) and other non-removal operations. Known MDM deployment tools, package managers, and macOS automation services are excluded by parent process. Results are tagged with a risk tier based on the target file path to surface the highest-priority hits first.

```
#event_simpleName=ProcessRollup2
| event_platform=Mac
| ImageFileName=/\/xattr$/
| CommandLine=/(\s-[a-zA-Z]*d[a-zA-Z]*\s.*com\.apple\.quarantine|com\.apple\.quarantine.*\s-[a-zA-Z]*d|\s-c\s)/i
| CommandLine != /\s-w\s/
| CommandLine != /\s-[a-zA-Z]*r[a-zA-Z]*\s.*\/Applications\//i
| ParentBaseFileName != /^(jamf|jamfagent|munki|puppet|chef|ansible|mdmclient|installd|restarter|com\.apple\.foundation\.UserScriptService)$/i
| case {
    CommandLine=/(\/Downloads\/|\/tmp\/|\/var\/folders\/|\/var\/tmp\/|\/Desktop\/)/i | TargetRisk := "HIGH";
    CommandLine=/(Dropbox|iCloud|Google Drive|OneDrive|Box)/i | TargetRisk := "HIGH";
    CommandLine=/\/Applications\//i | TargetRisk := "LOW";
    * | TargetRisk := "MEDIUM"
}
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName, TargetRisk], sortby=TargetRisk, order=asc, limit=10000)
```

---

## Query 2: TCC Database Access by Unexpected Processes

Hunt for processes accessing the TCC SQLite databases outside of `tccd` and known system processes. Covers both the user-level and system-level database paths. Most relevant for legacy environments or endpoints with SIP disabled — on modern macOS with SIP enabled this activity will be blocked at the kernel level, but any hits should be treated as critical.

```
#event_simpleName=ProcessRollup2
| event_platform=Mac
| CommandLine=/Library\/Application Support\/com\.apple\.TCC\/TCC\.db/i
| ImageFileName != /\/tccd$/
| ImageFileName != /\/trustd$/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName], sortby=@timestamp, order=desc, limit=10000)
```

---

## Query 3: Dylib Written to Sensitive Paths

Hunt for new `.dylib` files written to application bundle framework directories, `/usr/local/lib/`, or other paths commonly targeted in dylib hijacking. File write events in these locations by unexpected processes are a strong indicator of dylib staging.

```
#event_simpleName=MachOFileWritten
| event_platform=Mac
| TargetFileName=/\.dylib$/i
| TargetFileName=/\/usr\/local\/lib\//i
| table([@timestamp, ComputerName, UserName, TargetFileName, ImageFileName], sortby=@timestamp, order=desc, limit=10000)
```

---

## Query 4: DYLD Injection Environment Variables Set at Process Launch

Hunt for processes launched with `DYLD_INSERT_LIBRARIES` or `DYLD_LIBRARY_PATH` referenced in their command line. These environment variables force dylib injection at runtime and are not used in legitimate production software. Any occurrence outside of established developer tooling or on non-developer endpoints is high confidence.

```
#event_simpleName=ProcessRollup2
| event_platform=Mac
| CommandLine=/(DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH)/i
| CommandLine != /launchctl\s+(getenv|unsetenv)\s+DYLD_/i
| CommandLine != /simctl\s+spawn\s+.*launchctl\s+setenv\s+DYLD_/i
| CommandLine != /\.claude\/shell-snapshots\/snapshot-zsh-/i
| ParentBaseFileName != /^(launchd_sim|T3 Code \(Beta\)|osx-arm64)$/i
| ImageFileName != /^(\/opt\/homebrew|\/usr\/local)\/Caskroom\/claude-code\/[^\/]+\/claude$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName], sortby=@timestamp, order=desc, limit=10000)
```

---

## Notes

- All queries scoped to macOS endpoints using `| event_platform=Mac`
- CrowdStrike LogScale returns a maximum of 200 results by default. Each query uses `limit=10000` in the table command. Adjust time window or add additional filters if results are still being capped.
- Query 1 requires both the delete flag (`-d`) and `com.apple.quarantine` to appear together. The `-c` (clear all attributes) branch does not require an explicit quarantine string since `-c` removes all extended attributes including quarantine. The `| CommandLine != /\s-w\s/` exclusion prevents false positives from write operations. The `/Applications/` exclusion with `-r` removes MDM deployment noise where package managers recursively strip quarantine from app bundles.
- Query 1 tags each result with a `TargetRisk` field. `HIGH` — target path is in `~/Downloads/`, `/tmp/`, `/var/folders/`, `/Desktop/`, or a cloud sync directory (Dropbox, iCloud, OneDrive, Google Drive, Box); these are the most likely delivery paths for malicious payloads. `LOW` — target path is in `/Applications/`; likely a residual deployment or developer workflow that survived the other filters. `MEDIUM` — everything else; unknown or unlisted paths that warrant review. Results are sorted by `TargetRisk` ascending so `HIGH` rows appear first. Note: events with no recognizable file path in the `CommandLine` (relative paths, bare filenames, or no path at all) also land in `MEDIUM` — the risk tier is path-based only. When triaging `MEDIUM` results, prioritize any where the parent process is an interactive shell (`bash`, `zsh`, `sh`) as these represent the highest-confidence adversary execution pattern in the absence of a known high-risk path.
- Query 1 parent exclusions may need to be extended for your environment. If additional package managers or deployment tooling generate noise, add them to the parent exclusion filter rather than broadening the path exclusions — parent context is more reliable as a signal boundary. Parent exclusions are exact, anchored matches on the process base name so a similarly named binary cannot slip through. `node` and the JavaScript package manager launchers (`pnpm`, `npm`) are intentionally not excluded: they execute arbitrary JavaScript and Node-based payloads are common in macOS intrusions, so on developer endpoints expect some `xattr` hits from Node tooling and scope by device group rather than excluding the parent.
- Query 2 is most actionable on endpoints running macOS Catalina or earlier, or any endpoint where SIP has been disabled. On modern macOS with SIP enabled, direct writes to TCC.db are blocked at the kernel level — any hit indicates an unusual configuration or an exploited TCC management entitlement and should be escalated immediately.
- Query 2 will produce hits in environments running AI coding assistants (GitHub Copilot MCP, Claude Code CLI, and similar tools). The pattern appears as an AI tool process (`Claude`, `node`, or similar) spawning `zsh`, which calls `perl` or `sqlite3` to read TCC state — typically a TCC permission enumeration performed as part of a dev task. On modern macOS with SIP enabled these hits are always reads; confirm by reviewing the `CommandLine` field for `SELECT` statements. If the parent chain is an AI dev tool → shell → sqlite3 with only SELECT queries present, treat as low concern and baseline accordingly for your environment.
- Query 3 uses `MachOFileWritten` as the event type. CrowdStrike breaks file write telemetry out by file type — there is no generic `FileWritten` event. Dylibs are Mach-O binaries on macOS, so `MachOFileWritten` is the correct event simpleName. `PeFileWritten` is Windows-only (PE = Portable Executable).
- Query 4 is very high fidelity for non-developer endpoints. On developer endpoints, `DYLD_INSERT_LIBRARIES` may appear in profiling or debugging workflows — scope to exclude known developer machines if noise is a concern. Expected parent processes in developer environments include `node` (Node.js runtime, used by various dev tools and Electron apps) and `Claude` (Claude Code CLI, which uses DYLD injection for shell integration). Hits from these parents on developer endpoints are low concern; the same parents on non-developer endpoints or endpoints where these tools are not deployed warrant investigation.
- Query 4 excludes `launchctl getenv DYLD_*` and `launchctl unsetenv DYLD_*` via `CommandLine != /launchctl\s+(getenv|unsetenv)\s+DYLD_/i`. Both patterns are generated by Xcode's iOS Simulator and Expo/React Native tooling via `simctl spawn <UDID> launchctl getenv|unsetenv DYLD_INSERT_LIBRARIES` — `getenv` is a read, `unsetenv` is Expo cleaning up its own injection after a simulator session. Neither represents malicious activity.
- Query 4 also excludes the `simctl spawn ... launchctl setenv DYLD_` pattern via `CommandLine != /simctl\s+spawn\s+.*launchctl\s+setenv\s+DYLD_/i`. The Expo/simctl DYLD injection chain generates events at multiple levels — `xcrun`, `/bin/bash`, and `simctl` directly can all appear as the ImageFileName running this command depending on where in the chain CrowdStrike captures the event. The parent exclusions catch the direct simctl calls; this CommandLine exclusion catches the wrapper layers above them.
- Query 4 excludes the Claude Code CLI Homebrew binary via `ImageFileName != /^(\/opt\/homebrew|\/usr\/local)\/Caskroom\/claude-code\/[^\/]+\/claude$/i`. Claude Code (installed via Homebrew at `/opt/homebrew/Caskroom/claude-code/<version>/claude`) spawns child processes that inherit DYLD environment variables from its shell integration. The exclusion is scoped to the specific Caskroom installation path rather than any process named `claude`, so a malicious binary using that name in a different location will still surface. The match is anchored to the Homebrew Caskroom paths (`/opt/homebrew` for Apple silicon and `/usr/local` for Intel), so a binary placed at a lookalike path elsewhere will still surface.
- Query 4 excludes four additional parent processes common in developer environments. `launchd_sim` — the iOS Simulator's launchd; parent of `simctl`-driven `launchctl setenv DYLD_INSERT_LIBRARIES` calls used by Expo and React Native tooling to inject capability-loader libraries into the simulator environment. `T3 Code (Beta)` — the T3/Expo development tool that orchestrates simulator device hub processes; generates the same Expo injection pattern as `launchd_sim`. `osx-arm64` — ARM64 macOS installer binary; generates `DYLD_LIBRARY_PATH` hits via `sed` patching installer shell scripts (e.g. `mdb.sh`) to set library paths relative to the install location. `claude` as a parent is intentionally NOT excluded by parent name — a malicious binary could be named `claude` to blend in, so any DYLD activity with `claude` as parent that does not match the shell snapshot pattern should remain visible. The Claude Code shell integration pattern is excluded by CommandLine instead: `CommandLine != /\.claude\/shell-snapshots\/snapshot-zsh-/i` matches the specific zsh shell snapshot mechanism Claude Code uses (`/bin/zsh -c source /Users/<user>/.claude/shell-snapshots/snapshot-zsh-* && export CLAUDE_PLUGIN_DATA=...`). Any DYLD activity from a `claude` parent that does not match this CommandLine pattern will still surface. Extend the exclusion list as additional developer tooling is identified in your environment.
- Queries 3 and 4 are most impactful when correlated together — a new unsigned `.dylib` written to a sensitive path followed by a process launch with `DYLD_INSERT_LIBRARIES` set is a strong combined indicator of active dylib hijacking.
- Parent process context (`ParentBaseFileName`) is included in all process creation queries — unexpected parents such as browsers, mail clients, or scripting engines significantly increase confidence in any hit.

---

## Limitations

- **Query 2 — scope.** The query matches processes whose command line references a TCC database path. It does not see a process opening the database without the path appearing in its command line (for example, a script that builds the path internally). On macOS with SIP enabled, direct writes are blocked and hits are mostly reads, so the query is most useful on legacy endpoints or hosts with SIP disabled. It does not detect trusted-application abuse of TCC, where code runs inside a process that already holds TCC permissions and no database access occurs. The `tccd` and `trustd` exclusions reduce noise but do not imply those processes are safe — the highest-impact bypasses operate through trusted system processes and applications, which this query cannot see. A `sqlite3` hit is best read as reconnaissance (reads reveal which applications hold Full Disk Access) or legacy tampering, since normal permission changes go through System Settings, `tccutil`, or MDM profiles.
- **Query 3 — recall.** Coverage is intentionally limited to `/usr/local/lib/`. Dylibs staged in user-writable locations (for example `~/Library`, `/tmp`, `/Users/Shared`), inside application bundles, or in paths referenced by application runpath entries are not covered. A clean result means no dylib was written to that one path, not that no dylib staging occurred.
- **Query 4 — command line only.** Detection is based on the process command line, so it sees `DYLD_INSERT_LIBRARIES` and `DYLD_LIBRARY_PATH` only when supplied inline (`VAR=value <command>`, `env VAR=value <command>`, `launchctl setenv`, or an export inside a `-c` command string). Variables exported earlier in an interactive shell session and inherited by later child processes, set through an application's `LSEnvironment` Info.plist key, or set through a launchd plist `EnvironmentVariables` key do not appear in the command line and will not match. Hardened-runtime and SIP-protected binaries also ignore DYLD variables unless they carry the `com.apple.security.cs.allow-dyld-environment-variables` entitlement, so this technique mainly applies to non-hardened third-party binaries.
- **Not covered by this package.** Unsigned dylibs loaded by Apple-signed processes (the highest-confidence signal described in the hunt document) require module load telemetry, and TCC abuse through trusted applications has no standalone detection. Both are best addressed with image load telemetry and correlation with the queries above.
