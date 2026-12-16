# Threat Hunt: macOS-Specific Attacker Techniques

## Overview

Apple macOS presents a distinct security model from Windows and Linux, built around platform-level controls including Gatekeeper, System Integrity Protection (SIP), the Transparency, Consent, and Control (TCC) framework, and Apple Mobile File Integrity (AMFI). While these controls make macOS more resistant to traditional exploitation techniques, threat actors targeting macOS environments have developed reliable methods for bypassing each of them.

macOS threats are no longer a niche concern. Nation-state actors — particularly DPRK-affiliated groups targeting cryptocurrency and financial sector organizations — have developed mature macOS tooling. Commodity information stealers targeting macOS credentials, browser data, and cryptocurrency wallets are widespread and actively distributed. Enterprise environments operating macOS fleets without platform-specific detection content are operating with significant blind spots.

This hunt focuses on three macOS-specific techniques that appear consistently in real-world macOS intrusions: Gatekeeper bypass via quarantine attribute removal, TCC manipulation to gain unauthorized access to protected resources, and dylib hijacking for code injection into trusted processes. Detection content for this hunt covers CrowdStrike Falcon, Splunk, KQL (Microsoft Defender for Endpoint / Microsoft Sentinel), and Sigma.

---

## Hunt Hypothesis

If a threat actor has compromised a macOS endpoint within our environment, evidence of technique execution should be observable in endpoint telemetry as process creation events, file system activity, and image load events inconsistent with normal administrative or developer workflows.

Potential indicators may include:

- Use of `xattr` to remove the `com.apple.quarantine` extended attribute from executable files or application bundles outside of developer workflows
- Direct access to TCC database files, or `sqlite3` invocations referencing them, outside of normal permission-management workflows
- Creation of unsigned `.dylib` files in `/usr/local/lib/` or paths referenced by application runpath entries
- Unsigned dynamic libraries loaded by Apple-signed processes
- `DYLD_INSERT_LIBRARIES` or `DYLD_LIBRARY_PATH` environment variables set in process launches

---

## Data Sources

This hunt requires visibility into the following telemetry sources:

- **CrowdStrike Falcon** — Process execution telemetry, file write events, and module load events on managed macOS endpoints
- **Splunk** — Ingested endpoint telemetry from CrowdStrike or other macOS EDR sources
- **Microsoft Defender for Endpoint** — `DeviceProcessEvents`, `DeviceFileEvents`, and `DeviceImageLoadEvents` tables for macOS endpoints onboarded to MDE; note that some macOS-specific subsystem events (dylib load telemetry in particular) may route through the `DeviceEvents` table with specific `ActionType` values rather than the standard image load table — module load detection is not covered by the queries in this package (see Detection Coverage and Limitations)
- **macOS Unified Log** — Supplementary source for `tccd` activity and TCC access decisions (requires local collection or forwarding)

**A Note on macOS EDR Coverage**

Detection coverage for this hunt depends on having an EDR agent deployed and actively collecting telemetry from macOS endpoints. Environments that manage macOS without an EDR agent will have limited or no visibility into the process creation and module load events required for several of these detections. Verifying EDR deployment coverage across the macOS fleet should be a prerequisite for this hunt.

---

## Important Note on TCC Technique Scope

Direct SQLite manipulation of the TCC database (`TCC.db`) is documented here for historical context and for environments running macOS Catalina or earlier, or where System Integrity Protection has been disabled. Since macOS Big Sur (11.0), Apple placed both the system-level and user-level TCC databases under SIP constraints — direct writes via `sqlite3` fail with "Operation not permitted" unless the executing process holds Apple-signed TCC management entitlements. Detection content for TCC in this package focuses on the modern trusted-application abuse path, which remains fully viable on current macOS versions and is the technique most likely to be observed in the field.

---

## Hunt Technique 1: Gatekeeper Bypass via Quarantine Attribute Removal

macOS tracks files downloaded from the internet using the `com.apple.quarantine` extended attribute, which is written by browsers, mail clients, and other internet-facing applications at download time. When a user attempts to execute a quarantined file, Gatekeeper checks its signature and notarization status. The `xattr` command-line utility — a standard macOS system tool — can remove this attribute from files owned by the current user without elevated privileges, bypassing Gatekeeper entirely and allowing unsigned or malicious payloads to execute without any user warning.

Hunt for `xattr` process creation events with command-line arguments referencing `com.apple.quarantine` and the `-d` (delete) flag. Pay particular attention to invocations against executable files, `.app` bundles, or `.dmg` files outside of established developer directories. The `-c` flag (clear all attributes) is a functionally equivalent technique that removes quarantine alongside all other extended attributes and should also be monitored. `xattr` invocations spawned by browsers, mail clients, or scripting engines as a parent process are high-confidence indicators.

Legitimate use cases for this command are limited to developer and IT administration workflows. Any occurrence outside of established developer tool paths or approved administrative processes warrants investigation.

**MITRE ATT&CK:** T1553.001 — Subvert Trust Controls: Gatekeeper Bypass

Related detections that may be observed in conjunction with this activity:

- CrowdStrike Falcon — Process execution alert for `xattr` with suspicious arguments
- macOS Unified Log — Gatekeeper quarantine override events

---

## Hunt Technique 2: TCC Manipulation

The TCC framework controls application access to sensitive macOS resources including the camera, microphone, screen recording, contacts, calendar, photos, and full disk access. On modern macOS (Big Sur and later with SIP enabled), direct modification of TCC databases is blocked at the kernel level. The primary viable technique is **trusted application abuse** — injecting code into or executing under the context of an Apple-signed process that already holds broad TCC entitlements, thereby inheriting those permissions without any TCC consent prompt and without any database write.

Processes commonly targeted for their TCC entitlements include `Terminal.app` and `Finder.app`, both of which hold Full Disk Access on many configurations. Third-party applications granted broad TCC permissions by users — backup tools, screen recorders, productivity suites — may also be targeted.

Detection for this technique is most effective when combined with dylib hijacking detection (Technique 3), as dylib injection into a TCC-privileged process is the most common execution path. Standalone TCC detection opportunities include:

- File access events on `~/Library/Application Support/com.apple.TCC/TCC.db` or `/Library/Application Support/com.apple.TCC/TCC.db` by processes other than `tccd` and approved system processes (excluded to reduce noise; trusted system processes are not exempt from abuse)
- `sqlite3` process creation events with command-line arguments referencing TCC database paths (relevant for legacy/SIP-disabled environments; on current macOS most often reconnaissance, since reading the database reveals which applications hold Full Disk Access)
- `tccd` writing new entries to the database outside of expected user interaction windows

Behavioral signals matter more than database access on current macOS, because the highest-impact bypasses operate through trusted processes rather than around them. Hunt for unsigned or unexpected dylibs loaded into TCC-privileged processes, unexpected child processes of those applications (script interpreters, binaries in temp directories), `osascript` sending Apple events to Finder or System Events from unexpected parents, `launchctl` environment overrides that load an adversary-controlled TCC database, `tccutil reset` run by unexpected processes, and Finder renaming or moving the TCC folder or database (an APT38 procedure documented by MITRE). The queries in this package cover only the database-level, command-line signal; see Detection Coverage and Limitations.

**MITRE ATT&CK:** T1548.006 — Abuse Elevation Control Mechanism: TCC Manipulation (related: T1059.002 — Command and Scripting Interpreter: AppleScript)

Related detections that may be observed in conjunction with this activity:

- macOS Unified Log — `tccd` access grant and denial events
- CrowdStrike Falcon — Sensitive file access alerts on TCC database paths

---

## Hunt Technique 3: Dylib Hijacking

macOS applications load dynamic libraries (`.dylib` files) at runtime via the `dyld` dynamic linker. `dyld` searches a series of paths in a defined order based on how library references are recorded in the binary — including paths specified by `@rpath`, `@executable_path`, and `@loader_path` entries. If an attacker can place a malicious dylib in a path `dyld` searches before the legitimate library location, their code executes under the identity and permissions of the host application.

A particularly important attack surface is weakly linked dylibs (`LC_LOAD_WEAK_DYLIB`). When a binary uses a weak load command for a dylib that does not exist on the system, `dyld` silently skips it and the application continues running — leaving an open slot for a malicious dylib at that path. Standard hard dependencies (`LC_LOAD_DYLIB`) against missing paths crash the application on launch rather than creating a hijack opportunity.

This technique is particularly impactful when the target process holds TCC entitlements. Code injected via dylib hijacking into `Terminal.app` or `Finder.app` inherits Full Disk Access without any TCC prompt or database write.

Hunt for:

- New `.dylib` files created in `/usr/local/lib/` or in paths matching known application runpath entries
- Unsigned dynamic libraries loaded by Apple-signed processes — this is the highest-confidence signal and is captured in module load telemetry
- `DYLD_INSERT_LIBRARIES` environment variable set in any process launch — legitimate use is limited to developer profiling and local debugging workflows; any occurrence outside of established developer tooling or on non-developer endpoints is high confidence
- `DYLD_LIBRARY_PATH` set in process environment for non-developer processes

**MITRE ATT&CK:** T1574.004 — Hijack Execution Flow: Dylib Hijacking

Related detections that may be observed in conjunction with this activity:

- CrowdStrike Falcon — Unsigned module load alerts
- Microsoft Defender for Endpoint — `DeviceImageLoadEvents` for unsigned dylibs loaded by signed processes

---

## Detection Coverage and Limitations

The detection content in this package covers a subset of the indicators listed in the hunt hypothesis. Coverage is summarized below so that a clean result is interpreted correctly.

| Hunt indicator | Coverage | Notes |
|---|---|---|
| `xattr` removal of `com.apple.quarantine` | Yes | Process creation of `xattr` only; quarantine removal through other mechanisms is not visible |
| Direct access to TCC database files | Partial | Matches processes referencing TCC database paths in the command line; on SIP-enabled macOS hits are mostly reads |
| TCC abuse through trusted applications | No | No standalone detection; depends on correlation with dylib hijacking |
| New `.dylib` written to `/usr/local/lib/` | Yes, narrow | Single path by design; other staging locations are not covered |
| Dylibs staged in other paths or runpath entries | No | Requires broader file telemetry and baselining |
| Unsigned dylib loaded by an Apple-signed process | No | Requires module load telemetry; highest-confidence indicator |
| `DYLD_INSERT_LIBRARIES` / `DYLD_LIBRARY_PATH` | Partial | Command line only; variables exported earlier in a session or set via application or launchd plists are not visible |

A clean result from these queries means the specific patterns above were not observed. It does not rule out the techniques themselves. Environments with module load telemetry available should prioritize the unsigned dylib load indicator as a follow-on detection.

---

## Investigation Considerations

If indicators associated with these techniques are identified, investigators should consider the following:

- Is the `xattr` invocation associated with a known developer or IT administration workflow, or does it reference a file in a user download directory, temp path, or cloud sync folder?
- Does the process accessing the TCC database have a legitimate reason to do so, or is it an unexpected binary such as a script interpreter, a file from a temp directory, or a recently created executable?
- Does the newly created or modified `.dylib` file carry a valid Apple code signature, or is it unsigned or signed with an unrecognized certificate?
- Is the unsigned dylib load associated with a process that holds broad TCC entitlements — particularly `Terminal`, `Finder`, or a backup or productivity tool?
- Are multiple techniques present in close temporal proximity — for example, `xattr` quarantine removal followed shortly by a new dylib write and an unsigned module load in a privileged process?
- What is the parent process of the suspicious activity, and is it consistent with expected usage of the tool being abused?

---

## Conclusion

macOS-specific techniques exploit the seams between Apple's layered security controls rather than bypassing any single control directly. Gatekeeper bypass via quarantine attribute removal enables execution of unsigned payloads without user warning. TCC manipulation — primarily through trusted application abuse — provides access to sensitive hardware and data without consent prompts. Dylib hijacking enables code injection into legitimate processes, inheriting their identity and permissions. Together these techniques form a coherent post-access playbook that allows attackers to operate under the cover of trusted system processes.

Detection coverage for macOS has historically lagged behind Windows in enterprise environments. Building detection content specifically for these techniques addresses a meaningful gap in macOS fleet visibility and provides defenders with early-warning signals for activity that may otherwise go undetected.

---

## MITRE ATT&CK Summary

| Technique | ID | Tactic |
|---|---|---|
| Gatekeeper Bypass via xattr | T1553.001 | Defense Impairment |
| TCC Manipulation | T1548.006 | Privilege Escalation |
| Dylib Hijacking | T1574.004 | Stealth, Execution |
| Dynamic Linker Hijacking (DYLD variables) | T1574.006 | Stealth, Execution |

*Technique IDs and tactics verified against MITRE ATT&CK Enterprise v20.1. ATT&CK v19 retired Defense Evasion and split it into Stealth and Defense Impairment.*
