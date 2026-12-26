# Live Response NG (`lrng`)

A fast live-response triage agent for Windows and Linux DFIR, with two AI-aware
detection modules aimed at the current wave of AI-assisted malware. It's the
next-generation successor to a PowerShell live-response toolkit: a single
static binary, structured JSON output, parallel collection, and memory-safe
handling of hostile input. It builds from any OS; Windows has the full collector
set, and Linux covers processes, network, modules, accounts, persistence, kernel
modules, eBPF and the systemd journal behind the same interface.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/viewer-dark.png">
  <img alt="The lrng report viewer: a host's findings ranked by severity, under a strip of ATT&amp;CK tactics in kill-chain order" src="docs/images/viewer-light.png">
</picture>

*The [report viewer](#report-viewer) on a lab VM seeded with harmless
lookalikes of common Linux attacker techniques (see [Demo](#demo)).*

> **Status:** v0.23.0. On **Linux**, a default run covers processes, network
> (TCP + UDP, with per-socket process attribution via `/proc`), loaded modules,
> local accounts (with SSH keys' forced commands), persistence (cron, anacron, `at`,
> systemd, ld.so.preload, rc.local, XDG autostart, shell startup files, PAM, sudo
> rules, udev), kernel modules (with a cross-view that
> exposes a module hidden from the list), processes and sockets a rootkit hides
> from `/proc`, the eBPF programs loaded in the kernel, the systemd journal (SSH
> brute force, sudo and su, account changes, kernel warnings), read without
> journalctl, and the AI agents' configuration (MCP servers, hooks, instruction
> files with hidden text) — judged by about 70 Linux-specific path, process,
> network, kernel, log and command-line detections, with AI module A
> (LLM-callout detection) running too. As root, [watch mode](#watch-mode-beaconing)
> records a window before the snapshot and scores it for beaconing, as on
> Windows; see [Platform support](#platform-support).
>
> On **Windows**, a default run covers processes (with a process-tree,
> command-line analysis, offline Authenticode verification that names the
> signer, and the tricks implants play: marking themselves critical so killing
> them crashes Windows, running on a hidden desktop, back-dating their files,
> deleting their own image, wearing a stolen token),
> network (TCP + UDP, IPv4 + IPv6), services, ~20 autostart locations (and the
> registry keys UAC bypasses plant),
> scheduled tasks (cross-checked against the Task Scheduler's registry cache),
> WMI event subscriptions (including timer triggers), COM CLSID and TypeLib
> hijacking, ShimCache, AmCache, prefetch
> (with decoded run counts and times), sessions, local accounts, loaded modules,
> kernel drivers (each checked against LOLDrivers' list of known vulnerable and
> malicious drivers: bring your own vulnerable driver), named pipes and the
> files remote-execution tools leave, port proxies, the settings an intruder
> weakens (Defender's exclusions and protection, AMSI providers, WDigest, LSA
> protection, .NET's ETW and profiler variables), the Kerberos tickets cached in
> each logon session (golden tickets, overpass-the-hash, pass-the-ticket), the AI
> agents' configuration and the Windows event logs — including a domain
> controller's and a certificate authority's (DCSync, Kerberoasting, AS-REP
> roasting, shadow credentials, delegation and ACL backdoors, AD CS abuse), DNS
> tunnels and other covert channels — which can also be triaged offline from
> saved `.evtx` files on any OS — and known implants by their own strings and
> the files they stage (NIK C2, Project Lattice). A correlation pass lines the
> logs up against the live state. That's about 250 named detections, each mapped to MITRE ATT&CK, plus
> your own Sigma rules (or the bundled pack), an optional super-timeline,
> indicator (IOC) export and offline endpoint-intelligence attribution
> (ASN / country / cloud / CDN / hosting / Tor, air-gapped), an
> [ATT&CK Navigator layer](#attck-navigator-layers) of the findings (or a
> coverage map against the techniques a threat profile expects),
> [watch mode](#watch-mode-beaconing), which records processes, connections
> and DNS for a window before the snapshot and scores it for beaconing
> (HTTP, DNS and QUIC check-ins, rotation, tunnels, timed spawns), AI
> module A (LLM-callout detection), the Rust sidecar with AI module B
> (embedded-prompt-artifact scanner), and opt-in live process-memory scanning
> with YARA, memory-structure heuristics, an image-integrity check that finds
> code overwritten in memory (module stomping, hollowing, AMSI/ETW patching),
> a check of every thread's hardware breakpoints and the process's vectored
> exception handlers, which catches the AMSI/ETW bypasses that patch nothing,
> checks for indicators of direct and indirect syscalls (the Hell's Gate
> family, SysWhispers, RecycledGate, ...),
> recognizable stubs and extra copies of ntdll mapped around EDR hooks,
> a check of where threads started and a walk of each waiting thread's
> stack, which finds sleeping beacons, sleep-masked implants and spoofed
> stacks (call-preceded gadgets included), and Cobalt Strike and Havoc configurations decoded out of memory
> (C2 hosts, URIs, watermark, sleep), which go into the IOC export.
> Reports open in a [report viewer](#report-viewer): one offline HTML page, or
> `-format html` for the report and viewer in one file. See
> [Roadmap](#roadmap).

---

## Guided analyst console

On Windows, extract a release and double-click **Start-LRNG.cmd** beside **lrng.exe**. The local browser console offers **Quick triage**, **Full triage**, and **Persistence review**, shows collection scope and elevation, and provides progress, cancellation with partial evidence, and direct report downloads. On a Linux desktop, run **Start-LRNG.sh**. Operators can also use `lrng -ui`; `-ui-no-open` prints the local URL, and `-ui-reports <folder>` selects a different report root.

Reports open on **Start here** for priority signals, coverage gaps and a human handoff. Findings include rule-family review prompts, possible benign context, a review status and notes. **Download analyst handoff** produces a separate text summary while preserving the original evidence. Unexported reviews trigger a close/refresh warning. Same-tab draft recovery uses a hash of the report contents where session storage is available; export remains the durable handoff. Priority process findings offer a bounded, PID-specific memory-scan command with original-host and process-identity context. A **sample investigation** works in the console or standalone viewer without collecting a host.

The console binds only to loopback with a random session URL, and the first browser to open that URL claims the session; another browser, program or account that copies the address is refused and the terminal prints a warning. Collection profiles leave live DNS resolution, adaptive follow-up and process-memory scanning off. The standalone report viewer retains its offline policy. See the [analyst quickstart](docs/ANALYST_QUICKSTART.md) for the full workflow, storage paths and limits. Advanced collection and offline case-building options remain available through the CLI.

## Evidence graphs and guided investigation

Use `-graph` to connect source observations in an interactive offline evidence
graph. Each relationship says whether the source explicitly reported it or it
was inferred, explains its limits, and links back to the original records.

`-agent-trace spans.jsonl` imports existing normalized JSONL or OpenTelemetry
JSON agent spans and enables the graph. `-trace-only` imports them without
collecting this machine. Raw prompts, responses and tool arguments are omitted;
source-file hashes and span relationships are retained.

`-adaptive` adds one bounded follow-up pass over executable paths attached to
suspect/critical live findings: file metadata, capped hashing and Windows
signature checks. It records why each target was selected and respects
`-no-hash` and `-no-sign`. It also enables the graph.

```sh
lrng -no-dns -graph -format html -out case.html
lrng -agent-trace demo/agent-trace.jsonl -trace-only -format html -out trace.html
lrng -no-dns -adaptive -adaptive-budget 15s -adaptive-max-files 20 -out host.json
```

See [Investigation features](docs/investigations.md) for formats, budgets,
evidence semantics and current scope. These are opt-in additions to the
existing schema 1.2 report; existing report readers keep working.

## Modern intrusion detections and cloud audit analysis

The Windows default sweep also reads loaded users' Run-dialog history
(`runhistory`) and enabled app-specific WFP blocking filters (`wfp`). Shared
analytics and correlation add ClickFix-family lure indicators, context for
IDE tunnel abuse and signed-host/adjacent-DLL sideloading candidates. Findings
retain corroborating record references and explain attribution limits.

`-cloud-audit` imports supplied logs for LLMjacking investigation: model-service
enablement, invocation-logging deletion and invocation bursts with related
context. `-cloud-only` analyzes them without collecting this workstation.
Cloud APIs are never contacted and model request/response content is omitted.

```sh
lrng -no-dns -graph -format html -out host.html
lrng -cloud-audit audit.json -cloud-only -format html -out cloud.html
lrng -cloud-audit demo/cloud-audit.jsonl -cloud-only -llm-burst 3 -out demo.json
```

See [Modern detections](docs/modern-detections.md) for rules, native
AWS/GCP/Azure formats, normalized JSONL, budgets and coverage limits, and
[Project Lattice coverage](docs/lattice-coverage.md) for a C2 roadmap mapped
feature by feature to the rules that detect it.

## Why

Classic endpoint triage dumps artifacts; signatures then try to match known
bad. AI-assisted malware leans on code that's generated and mutated per-build,
which defeats signatures — so the right response is the one live response was
always built on: **collect behavior, not hashes.** This tool doubles down on
behavioral triage and adds two indicators specific to the AI-assisted class:

- **Runtime LLM callouts.** Some samples call a commercial LLM API mid-execution
  to generate commands or decide what to do next (LameHug asked a model hosted
  on Hugging Face for its commands). A connection to LLM inference
  infrastructure from a process with no business making one (a script host, a
  random service) is a real, current signal.
- **Embedded prompt artifacts.** Samples that carry LLM instructions, chat-API
  scaffolding, provider endpoints, or API keys as embedded strings — whether to
  call a model or because a model wrote them — leave scannable traces.

Everything else is classic triage done well. The "AI" framing is kept honest:
two concrete indicators, not a buzzword applied to the whole tool.

---

## Architecture

A **Go framework** does broad, concurrent artifact collection and emits one
report. A **Rust sidecar** does the work that benefits from memory safety on
attacker-controlled input. They speak newline-delimited JSON over a pipe.

```
                 ┌──────────────────────────────────────────┐
  CLI / config ─▶│                lrng (Go)                 │
                 │                                          │
                 │  dispatcher ─▶ collectors (parallel)     │
                 │          processes · services · autoruns │
                 │          scheduledtasks · shimcache      │
                 │          prefetch · amcache · sessions   │
                 │          modules · localaccounts · udp   │
                 │          comhijack · wmi                 │
                 │          drivers ─ LOLDrivers (BYOVD)    │
                 │          lateral · defenses · kerberos   │
                 │          implants · aiagents             │
                 │          rootkit (Linux)                 │
                 │          network                         │
                 │            └─ AI module A (LLM callouts) │
                 │          eventlog (live, or -evtx)       │
                 │            └─ built-in rules + Sigma     │
                 │  shared analytics: command lines,        │
                 │  process tree, paths, shortcuts, hashes, │
                 │  signatures                              │
                 │                                          │
                 │  post-passes ─▶ correlation · timeline   │
                 │                                          │
                 │  results ─▶ JSON or JSONL + .sha256      │
                 └──────────────────────────────────────────┘
                        │ request             ▲ response
                        │ (one JSON line)     │ (one JSON line)
                        ▼                     │
                 ┌──────────────────────────────────────────┐
                 │           lrng-sidecar (Rust)            │
                 │                                          │
                 │  scan_prompts ← AI module B on files     │
                 │  scan_memory  ← YARA-X + module B +      │
                 │                 memory heuristics,       │
                 │                 image integrity, hooks,  │
                 │                 system calls and stacks  │
                 │                 on live process memory   │
                 └──────────────────────────────────────────┘
```

**Why the split, and why a separate process (not cgo/FFI) for v1:**

- The sidecar parses hostile input. Rust's memory safety means a malformed
  sample can produce a wrong answer, but not memory corruption.
- A panic is still possible, and process isolation handles it: the scanner
  dies alone instead of taking down the whole collection run. (The sidecar
  also catches its own panics and returns them as an error line.)
- No cgo toolchain coupling; the boundary is a stable JSON schema either side
  can evolve. A future version can swap the transport for a static FFI library
  without touching the contract.

The Go framework has **zero third-party dependencies** — Windows calls go
through the standard-library `syscall` package (plus a small read-only
registry reader, `internal/winreg`), so the agent builds from a clean checkout
with just the Go toolchain.

Every collector runs in its own goroutine under its own timeout. A collector
that panics becomes an error result. A collector that hangs (stuck in a system
call, say) is abandoned after its timeout plus a short grace period. Either way
the run finishes and the report gets written; Ctrl+C (or SIGTERM) writes
whatever was collected so far, and collectors that hadn't started are listed as
not run.

---

## What gets collected

**`processes`** — PID, PPID, parent name, name, thread count, full image path
and its SHA-256, command line, start time, owner (SID and `DOMAIN\user`),
session, integrity level, a `suspicious_path` flag, the threads wearing
another account's impersonation token (`impersonation_tokens`), and the Authenticode
`signature_state` (`trusted`/`untrusted`/`unsigned`) of the image with the
`signer` it names, verified offline against embedded signatures and security
catalogs (`-no-sign` skips it). The signer is the certificate's display name
(for a catalog-signed Windows binary, the catalog's: "Microsoft Windows"); it's
attacker-chosen text, so it is length-capped and any control or bidi-override
character is shown as a `\uXXXX` escape. When a parent was
created *after* its child, the PID has been reused, so the record is marked
`parent_pid_reused` instead of naming the wrong parent. Anything that couldn't
be read is listed per record in `query_errors`. Every process is judged as
part of a tree (see [Detections](#detections)). On Windows, each process's
environment is read for the .NET runtime's own variables — ETW switched off
(`COMPlus_ETWEnabled=0`), a profiler DLL set to load (`COR_PROFILER`,
`CORECLR_PROFILER`) — and only those are recorded (`runtime_env`): an
environment also holds secrets, so nothing else in it is kept. The same read
gives the desktop each process started on: a program on a desktop of its own,
rather than the user's, is how a hidden VNC (HVNC) works out of sight. Each
process's critical flag is read too (`critical`): Windows marks only its own
core processes critical, so that their exit stops the system, and malware marks
itself to be unkillable — a finding then warns that ending it will crash the
host. Every image file's times are checked for back-dating (on Linux, through
`/proc/<pid>/exe`).

**`network`** — every IPv4 and IPv6 TCP connection and listener with state,
local/remote endpoints and owning PID/process, plus module A's findings and
the generic network heuristics. With `dnscache` selected, each connection also
carries the hostnames the DNS cache holds for its remote address.

**`udp`** — IPv4 and IPv6 UDP endpoints with their owning PID/process.

**`services`** — every service from the registry: image path (raw and
expanded), the normalised program and its SHA-256, `ServiceDll`, start type,
service type, account, recovery `FailureCommand`, and the key's last-write
time (≈ when it was installed or changed). Each service's program and DLL are
checked for back-dated file times.

**`drivers`** — every kernel driver on the host: each module the kernel has
loaded (from its own module list, so nothing is missed for lack of a service
key) and each driver registered as a service but not loaded, merged into one
record per file with its load order, service names, start type and the key's
last-write time. Every file gets its SHA-256 and its **Authenticode digest**
(the hash a signature covers, which stays the same when a driver is re-signed),
and both are looked up in the bundled [LOLDrivers](https://www.loldrivers.io)
list of known vulnerable and malicious drivers (over 700 drivers and 2,300
known builds), offline. That is the check for **bring your own vulnerable driver** (BYOVD): an
attacker with admin rights loads a legitimately signed driver with a known flaw
to run code in the kernel (to kill EDR, strip process protection or load a
rootkit), and Windows lets it because the signature is valid. Only exact hashes
match: LOLDrivers' file names are hunting leads, not detections, since a patched
build keeps its name. A match names the entry, its CVEs, which hash matched and
whether that build loads with HVCI on, and links to its LOLDrivers page; the
drivers worth a second look get their signer named. The first record is the
host's driver-loading policy: kernel code integrity, test signing, kernel
debugging, memory integrity (HVCI) and Microsoft's vulnerable driver blocklist.
Crash-dump copies of storage drivers (`dump_storahci.sys`) are hashed as the
file they were loaded from. The Authenticode digest is checked against an
independent implementation on 207 Windows binaries and, in CI, against
Windows' own for every loaded driver. `-no-hash` lists the drivers without
checking them.

**`lateral`** — what remote-execution and C2 tooling leaves on a host. Every
named pipe is listed (by name, from `\\.\pipe\`, none of them opened) and the
ones known tools use by default are reported: Cobalt Strike's (`msagent_##`,
`postex_####`, `MSSE-####-server`, its Chrome look-alikes and the names
published malleable profiles set), other frameworks' and malware families'
(Covenant, PoshC2, SUNBURST, Turla, ...), credential tools' (Koh, WCE),
potato exploits' (a pipe named after a path to another pipe, which a coerced
SYSTEM service opens), and remote-execution tools' (PsExec, RemCom as
Impacket's psexec uses it, PAExec, CSExec). A bare system pipe name
(`spoolss`, `ntsvcs`, `wkssvc`) never matches, only the suffixed forms C2
profiles use. It also looks for the output files Impacket's wmiexec, dcomexec
and smbexec write to `ADMIN$` and `C$` and delete once read: one left behind
is from a session that ended before it could, and its record keeps the start of
the attacker's last command output. The same pipe names are judged in Sysmon's
pipe events (17, 18), which name the program. And it lists the port proxies
`netsh interface portproxy` set up (the IP Helper service relays a local port
to another address): one aimed at RDP, SMB, WinRM, LDAP or SSH, or at a public
address, is a pivot.

**`defenses`** — the settings an intruder weakens first, one record per area
holding every value read (so an absent setting, Windows' default, is told
from one set to its default). Microsoft Defender: every exclusion (paths,
extensions, processes and addresses, from its preferences and from group
policy), graded by what it opens (a whole drive, a temporary or download
folder, an executable extension or a script host is *suspect*; a vendor's own
folder is *notable*), and its protection switched off (real-time, behaviour,
script scanning, cloud, tamper protection). Credentials: WDigest set to keep
passwords in clear text in LSASS, LSA protection switched off, RDP's
Restricted Admin mode (which accepts a hash as a logon), NTLMv1, and a domain
controller's DSRM administrator allowed to log on over the network. AMSI: every
registered antimalware provider and the DLL its CLSID loads — Defender's
provider pointing anywhere but Defender's `MpOav.dll`, no provider at all
while Defender is installed, or a provider DLL in a user's profile or a
temporary folder. And the .NET runtime's variables (ETW off, profilers) set in
the system's environment, each signed-in user's, and each service's.

**`autoruns`** — the auto-start extensibility points: per-machine and per-user
Run/RunOnce (+ WOW64 and policy) keys with Task Manager's enable/disable state,
Winlogon `Shell`/`Userinit`/`Taskman`/`AppSetup`, legacy `Windows\Load`/`Run`,
`AppInit_DLLs`, `AppCertDLLs`, Image File Execution Options debuggers (native
and WOW64), SilentProcessExit monitors, `BootExecute`, the LSA authentication
packages / security providers / password filters, Command Processor
`AutoRun`, print monitors, netsh helpers, the screensaver, and the Startup
folders — with `.lnk` shortcuts resolved to the target and arguments they
launch. Each entry carries the key's last-write time, the command (expanded
under the right user's profile, with the raw value kept), the image and its
SHA-256. User hives are read for local, domain and Microsoft Entra ID
(`S-1-12-1-…`) accounts. The accessibility programs the logon screen starts
before anyone signs in (`sethc`, `utilman`, `osk`, `magnify`, `narrator`,
`displayswitch`, `atbroker`) are compared byte for byte with `cmd.exe`,
`powershell.exe`, `explorer.exe` and `taskmgr.exe` and judged by the original
file name in their version resource: one replaced by a shell is a SYSTEM
backdoor at the logon screen. Each user's hive is checked for the keys UAC
bypasses plant: a command under `ms-settings` (fodhelper, computerdefaults),
`mscfile` (eventvwr), `exefile\shell\runas` (sdclt), `Folder` with an empty
`DelegateExecute` (sdclt), wsreset's AppX key, `App Paths\control.exe`, or a
per-user `%windir%` (the SilentCleanup task) — each makes an auto-elevating
Windows program run that command elevated, without a prompt. Autostart programs'
file times are checked for back-dating.

**`scheduledtasks`** — the Task Scheduler store parsed from task XML
(principal, run level, logon type, triggers, each action), the task file's
timestamps, action image hashes, and a cross-check against the registry cache
(`TaskCache\Tree`): tasks hidden by deleting their security descriptor, tasks
whose file is gone, and task files never registered.

**`shimcache`** — the AppCompatCache (Windows 10/11 `10ts` format): path and
file last-modified time per entry. (The registry copy is written at shutdown.)

**`amcache`** — the AmCache hive (`Amcache.hve`): programs that were present on
the host, each with its path, SHA-1, PE link date, publisher, version and the
key's last-write time. Covers the current `InventoryApplicationFile` layout and
the legacy `Root\File` layout. AmCache outlives the binaries it records, so it
surfaces tools that ran and were deleted; a program in an unusual path is raised
as `execution.amcache_unusual_path`. The hive is read live and best-effort —
if it's locked, the collector says so rather than failing — and parsed by a
dependency-free offline hive reader, so no binary is shelled out to.

**`prefetch`** — the prefetch directory with per-file timestamps and the
executable name/path-hash decoded from each `.pf` filename, and whether the
prefetcher is enabled. Each `.pf` body is also decompressed (Xpress Huffman)
and decoded: format version, run count, the recent run times (up to eight), the
files the program referenced on its runs, and the volumes (device path, serial,
creation time). A program that ran from a temp, download or world-writable path
is raised as `execution.prefetch_unusual_path`.

**`sessions`** — terminal and RDP sessions: id, state, station, user, client
name and IPv4 address, logon/connect/disconnect/last-input times, and whether
RDP is enabled (and on which port).

**`localaccounts`** — local users with privilege, RID, flags, password last
set, last logon, logon and bad-password counts, account expiry, and whether the
sign-in screen hides them; and the members (with SIDs) of Administrators,
Remote Desktop Users, Remote Management Users and Backup Operators.

**`modules`** — the loaded modules of every process lrng can open, one record
per process. A DLL loaded from a user-writable or temporary path is flagged.
When the .NET Framework runtime is loaded, the record names it (`clr_runtime`)
and says whether the process's own image is a .NET program (`image_kind`,
read from the file's CLR header).

**`comhijack`** — COM class registrations (CLSID servers) across the machine
class store (`HKLM\…\Classes\CLSID`, native and WOW64) and each loaded user's
own store. For each it reads the `InprocServer32`/`LocalServer32` server, its
`ThreadingModel` and any `TreatAs` redirect, and judges the COM-hijacking
patterns (T1546.015): a per-user registration that shadows a machine one (a
user's class store is consulted first, so it wins), a server DLL/EXE in a
user-writable or temporary path, a scriptlet (`scrobj.dll`) or script-host /
LOLBin server, and `TreatAs` remaps. Detection is behavioural, not a list of
"known abused" CLSIDs. A host has tens of thousands of legitimate CLSIDs, so
only registrations that trip a heuristic are recorded; the totals scanned are
in the result metadata. The same walk also covers the **TypeLib** class stores
(`…\Classes\TypeLib`, native and WOW64, machine and per-user): a COM object
loads its registered type library when it is instantiated, so a registration
that names a script moniker instead of a `.tlb`/`.dll`, sits in a user-writable
path, or (per-user) shadows a machine entry is flagged the same way
(`persistence.typelib_*`, also T1546.015).

**`wmi`** — WMI permanent event subscriptions in `root\subscription` (and the
legacy `root\default`): the `__EventFilter` trigger queries, the
`__EventConsumer`s — including the `CommandLineEventConsumer` command and the
`ActiveScriptEventConsumer` engine and script text — and the
`__FilterToConsumerBinding`s that make them live (T1546.003). Read from the CIM
repository over COM through a hand-rolled, dependency-free client (nothing is
shelled out to `wmic` or PowerShell). A clean install carries essentially none,
so every object is surfaced; the fileless script consumers and the active
bindings rank highest, while the stock `SCM Event Log Consumer` is left quiet.
It also enumerates the `__TimerInstruction` objects (interval and absolute) and
calls out an `__EventFilter` that triggers on a `__TimerEvent`
(`persistence.wmi_timer`, `persistence.wmi_timer_filter`): a timer makes a
subscription fire on a schedule, with no system-event trigger at all.

**`eventlog`** — the DFIR-relevant Windows event logs, parsed from `winevt\Logs`
with a dependency-free, read-only EVTX/binary-XML reader (no `wevtutil` or
PowerShell shelled out to). It targets the channels that matter — Security,
System, Application, Windows PowerShell and PowerShell/Operational,
TaskScheduler, WMI-Activity, Windows Defender, both TerminalServices logs and
Sysmon — and, within them, the events that matter: the security-relevant ones
(log cleared, service installed, account created, privileged-group change,
remote logon, Defender detection) are recorded in full, Sysmon's driver loads
(event 6) are matched against the vulnerable-driver list by their SHA-256 or
SHA-1 (so a driver loaded and gone before lrng ran is still caught), while high-volume command-bearing
events (process creation 4688, PowerShell script blocks 4104) are kept only when
a rule fires. Command lines inside events run through the same analytics as
processes, services and task actions, so an encoded-PowerShell or
download-cradle payload is caught whether it is running now or only logged. Each
record carries the normalised `System` fields (provider, event id, level, the
`TimeCreated` timestamp, computer, the actor SID, process/thread id) and the
`EventData`/`UserData` values. Each log streams through 64 KiB at a time, so a
log of any size is read in constant memory, newest record first: if the time
budget runs out part-way through a huge log, what was read is the latest
activity, and the result says it was cut short. A record that carries a finding
is never displaced by a routine one (the always-kept events have their own
budget, and the system's own 4672 service logons are skipped as volume), so a
log clear or a service install can't be pushed out of the report by a busy
server's noise. A log the event-log service won't let lrng open is reported and
skipped — read it from a shadow copy or image then. The same parser also runs
**offline** on a supplied `.evtx` (or a directory of them) with `-evtx`, on any
OS, applying the identical classification — for an exported log, a Volume Shadow
Copy, or a file pulled from a disk image.

On a **domain controller** or a **certificate authority**, the same logs show
attacks on Active Directory: DCSync (replication rights used by an account that
isn't a domain controller, 4662), Kerberoasting (one account asking for
RC4-encrypted tickets to many services that run as user accounts within
minutes — 4769s aggregated across the whole log), AS-REP roasting (4768
without pre-authentication), the DPAPI domain backup key read, and the
directory changes (5136) that plant backdoors: shadow credentials
(`msDS-KeyCredentialLink`), resource-based and classic constrained
delegation, an SPN added to a user (targeted Kerberoasting), DCShadow's
domain-controller SPNs on an ordinary computer, AdminSDHolder's permissions,
and replication rights granted on the domain (the new security descriptor is
parsed and only trustees that don't hold them by default are reported), with
SID history (4765, 4738), DSRM password changes (4794), certificate logons as
a computer account (PetitPotam + ESC8), the KDC's certificate SID mismatch (an
abused certificate meeting the SID the CA stamps in), certificate requests with
a requester-supplied subject alternative name or application policies (ESC1,
ESC6, ESC15 — as Certipy sends them), ESC1-shaped templates and templates
changed into that shape (ESC4), and DNS records named for Kerberos and NTLM
reflection (CVE-2025-33073). Each needs its auditing on: directory changes
(5136) and Certificate Services (the audit policy and the CA's own audit
filter) are off by default, and directory access (4662) is logged only for
the rights an object's audit entries (SACL) name. Sysmon's
network (3), remote-thread (8), DNS (22) and process-tampering (25) events add
DNS tunnels (many long, random-looking names under one domain, per program),
DNS sent straight to a public resolver, QUIC from programs that aren't browsers,
signed proxy-execution binaries reaching the internet, injected threads and
process hollowing; its registry events (12, 13) show UAC-bypass keys even when
they were deleted seconds later (as NIK C2 does); Windows PowerShell's event 400
shows a PowerShell 2.0 downgrade.

**`implants`** — specific implant families, found by what they are rather than
how they behave. On Windows, the programs running from outside the Windows and
Program Files folders, and the programs sitting where NIK C2 copies itself (each
user's `AppData\Roaming\Microsoft\Network` and temporary folder), are searched
for a family's own strings (up to 64 MB each and 1 GB in all; only Go programs
for NIK C2); the users' and Windows' temporary folders are checked for the files
NIK C2 stages (its bootkit placeholder, its lock screen's page and batch file, a
copy of the master boot record). On Linux, the images of processes running from
outside the system's program folders are searched through `/proc/<pid>/exe`, so
one deleted after launch still is, along with the executables directly in
`/tmp`, `/var/tmp` and `/dev/shm`. The families are **NIK C2**, the AI-enabled
Go RAT Cisco Talos described in October 2026, and **Project Lattice**, an
adversary-emulation C2 by this tool's author (agent and team server; see
[Project Lattice coverage](docs/lattice-coverage.md) for how lrng detects every
feature on its roadmap). The marker strings are kept encoded in lrng's own
source, so lrng is never mistaken for an implant.

**`kerberos`** — the Kerberos tickets cached in each logon session, from LSA
(the list `klist` shows: client, server, times, encryption type and flags; no
ticket or key is ever retrieved), each judged for what forged and stolen
tickets look like: a TGT valid for days or years, an RC4-encrypted TGT where
other tickets are AES, another account's TGT in a session. Reading every
session's cache needs SYSTEM; run as an administrator, lrng reads its own
session's and says so (`meta.all_sessions`).

**`aiagents`** *(Windows and Linux)* — how the AI agents on the host are set up.
Every AI client's MCP servers (Claude Desktop, Claude Code with its per-project
servers and managed files, Cursor, VS Code and VS Code Insiders, VSCodium,
Windsurf, Cline and Roo Code in VS Code or Cursor, Gemini CLI, Codex, Zed,
Continue with its `mcpServers` blocks, Goose, Amazon Q) are recorded with the
command or URL they start or reach, and the names of their environment — the
values only for the variables that load code (below), never anything else;
anything in arguments, URLs and hook commands that looks like a credential is
redacted. An MCP server is a program a client starts by itself, with the
user's rights, at every start: one started from a temporary folder, one fetched
from a URL or a git repository at each start, one reached at a bare public IP
or over plain HTTP, one whose environment makes it load code nobody named on
its command line (`LD_PRELOAD`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`,
`BASH_ENV`, `PYTHONSTARTUP`, `PERL5OPT`, .NET startup hooks and profilers;
`NODE_OPTIONS`, `JAVA_TOOL_OPTIONS` and `RUBYOPT` only with an option that
loads a module or agent; `PYTHONPATH`, `NODE_PATH`, `LD_LIBRARY_PATH` and the
like only with an entry in a temporary folder), and Claude Code hooks that run
a download cradle or code from a temporary folder are reported. Home directories are swept (bounded, skipping package
caches and build output) for the instruction files agents read from projects —
`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Cursor's rules,
`copilot-instructions.md`, Claude's commands and agents, Windsurf's and Cline's
rules — and project MCP and settings files, and every one is checked for text a
person reading it can't see: Unicode tag characters (decoded into the finding),
bytes smuggled in runs of variation selectors (decoded), bidirectional controls
and zero-width characters outside emoji and the scripts that need them — the
"rules file backdoor".

**`memory`** *(opt-in)* — YARA rules, the module-B prompt scan, memory
structure heuristics, an image-integrity check (the code each process mapped
from an image file, compared with that file) and, on Windows, each thread's
hardware breakpoints and the process's vectored exception handlers, over the
live memory of every process (or the ones you pick). See
[Memory scanning](#memory-scanning-yara).

**`dnscache`** *(opt-in)* — the DNS resolver cache: each cached name, its
record types, and the addresses it resolved to (read with cache-only lookups,
so nothing goes on the network). Selecting it also turns on **DNS
correlation** in `network`. It's opt-in because it reads the cache through the
undocumented `DnsGetCacheDataTable` API. The cache is snapshotted once, before
module A resolves anything, so lrng never pollutes the evidence it reports.

**`kmod`** *(Linux)* — kernel modules: every loaded module from `/proc/modules`
with its size, users and taint flags; what loads at boot (`modules-load.d`,
`/etc/modules`); modprobe's `install`/`remove` hooks, which run a command as
root whenever a module is requested (stock blacklisting with `/bin/true` and
modprobe chaining stay quiet); and the kernel-wide taint, decoded letter by
letter. A cross-view of `/sys/module` against `/proc/modules` exposes a module
that is loaded but removed from the list — how kernel rootkits hide. Config
files are resolved before reading, so Debian's `modules.conf -> /etc/modules`
link and merged `/usr` are read once.

**`rootkit`** *(Linux)* — what a kernel rootkit hides from the tools an
administrator runs. Every PID up to the larger of the highest listed and the
last one the kernel handed out is asked for directly: a process whose
`/proc/<pid>` answers but which `/proc`'s listing leaves out is hidden (threads
answer too, and are told apart by their thread-group id; a process started
during the probe is dropped on a second listing). Every TCP and UDP socket the
kernel's own `sock_diag` netlink lists, in two dumps, is looked for in
`/proc/net`: one missing there is filtered from what `netstat` reads. lrng
reads `/proc` and netlink itself, so an `LD_PRELOAD` hider fools neither side.
The Linux `autoruns` collector adds the authentication and device-event
surfaces a rootkit's backdoor uses: PAM (a module loaded by path from outside
the PAM directories, `pam_exec` — with the password, `expose_authtok` — and
every PAM module file checked against its Debian package's md5), sudo rules
that run anything without a password (graded by who gets them), and the
programs udev rules in `/etc` run as root on device events.

**`ebpf`** *(Linux, needs root)* — the eBPF programs loaded in the kernel, read
with `bpf(2)` (no `bpftool`): type, name, tag, loader uid, load time, maps, run
count, and the bpffs paths that keep it alive after its loader exits (the
program pinned itself, or a pinned link attaching it); pinned maps and links
are records of their own. Each
program's translated instructions are decoded and every helper call is named
through `/proc/kallsyms` the way `bpftool` does; programs calling the helpers
that act on user space — `bpf_probe_write_user`, `bpf_override_return`,
`bpf_send_signal` — are flagged.

**`journald`** *(Linux)* — the systemd journal, read straight from its files
(`/var/log/journal`, `/run/log/journal`; newest first, within a byte budget)
by a dependency-free reader for both the regular and the compact layout, with
compressed fields decoded (zstd, journald's default codec on current
distributions, and LZ4). Only security-relevant events become records: SSH logons, and
failed attempts aggregated per source address (a success after a burst of
failures from the same address is flagged), sudo and su, account and group
changes, cron commands that trip the command-line rules, and the kernel's own
warnings about unsigned modules and `bpf_probe_write_user` programs. A message
is attributed to sshd, sudo, su, an account tool, cron or the kernel only when
journald's own fields (`_UID`, `_COMM`, `_TRANSPORT`) agree with the name it
claims; one planted with `logger -t sshd` becomes `defense.log_spoofing`
instead of a logon. Each event carries its time, so `-timeline` places it. Decompression is
bounded at 16 MiB a field and 128 MiB a file; xz-compressed fields, rare in
practice, are counted, not decoded.

---

## Detections

Every finding has a rule id, a severity (`info` → `notable` → `suspect` →
`critical`), a confidence (0–100) and a sentence saying what was seen. Findings
also carry a MITRE ATT&CK technique where one applies; a generic prompt
artifact or a Sigma rule without an ATT&CK tag can leave it unset.
Rules are deliberately specific — they match a
technique's mechanics, not a program's name — and each one is unit-tested
against both malicious and ordinary examples.

| Area | Rule ids |
|---|---|
| **Command lines** (processes, services, autoruns, task actions) | `exec.powershell_encoded` (decodes the payload into the finding), `exec.download_execute`, `exec.download_cradle`, `exec.powershell_reflective_load`, `exec.mshta_script`, `exec.rundll32_script`, `exec.regsvr32_scriptlet`, `exec.certutil_decode`, `exec.lolbin_proxy`, `exec.wmic_process_create`, `lateral.wmiexec`, `lateral.smbexec` and `lateral.atexec` (*critical*: the shells Impacket's and NetExec's wmiexec, dcomexec, mmcexec, smbexec and atexec run, in the shapes their source builds, T1047, T1569.002, T1053.005), `cred.lsass_dump` (comsvcs MiniDump, procdump), `cred.hive_or_ntds_dump`, `impact.inhibit_recovery` (vssadmin/wbadmin/bcdedit), `defense.clear_event_logs`, `defense.disable_defender`, `defense.firewall_disabled`, `persistence.account_created`, `persistence.admin_group_add`, `defense.powershell_downgrade` (`powershell -version 2`: no script-block logging, no AMSI, T1689), `cred.browser_remote_debugging` (a Chromium browser started with `--remote-debugging-port` on the user's own profile, how infostealers read cookies past app-bound encryption, T1539), `network.portproxy_rule` (`netsh interface portproxy add`, T1090.001), `cred.wifi_keys` (`netsh wlan show profile … key=clear`: saved Wi-Fi passwords in clear text, T1555), `defense.raw_disk_access` (a script opening `\\.\PhysicalDrive`: the master boot record read or rewritten past every file permission, T1006), `exec.mshta_local_file` (mshta running an HTML application from a temporary or download folder: HTA droppers, NIK C2's lock screen, T1218.005); context at *notable*: `exec.powershell_hidden`, `exec.frombase64`, `exec.obfuscated_blob`, `exec.scheduled_task_create`, `exec.service_create`, `discovery.av_product` (asking Security Center which antivirus is installed, T1518.001), `exec.c2_shell_recon` (`chcp 65001` and reconnaissance in one line: the wrapper Go and Python implants put around each shell command, T1059.003) |
| **Process tree** | `process.masquerade_path` (a system binary name outside its Windows directory), `process.unexpected_parent` (e.g. `lsass.exe` not started by `wininit.exe`), `process.document_app_child` (Office → shell), `process.server_app_child` (w3wp → shell: web shell), `process.wmi_child`, `process.service_shell`, `process.name_typosquat` (`scvhost`, `Isass`), `process.unusual_path`; and from each process: `defense.critical_process` (*critical*: a process outside Windows' own core set marked critical, so ending it crashes the host — the finding says not to; *notable* for a Windows program Windows doesn't mark, T1685), `defense.hidden_desktop` (a process started on a desktop of its own: *critical* for explorer, *suspect* for browsers and shells, the hidden VNC that works in the user's session out of sight; browser sandboxes' and Windows Search's desktops excepted, T1564.003), `defense.timestomp` (*suspect*: an image dated before 1980, which no file system or archive a program arrives through records; *notable* in the future, T1070.006 — also on autostart and service programs, and on Linux); `process.deleted_binary` on Windows too (a running image no longer on disk: self-deletion through an NTFS stream rename, T1070.004); stolen tokens: `privesc.thread_impersonation` (a thread wearing another account's impersonation or delegation token in a sacrificial host such as rundll32 or notepad, a program in a temporary folder or a shell; *notable* outside Program Files and the Windows folder; servers, which impersonate their clients, pass, T1134.001), `privesc.stolen_token_process` (a process running as a different account from its verified parent, when the parent isn't one of Windows' session, service, scheduler, WMI or run-as brokers: *suspect* for a user's process starting a SYSTEM one and for sacrificial or temporary-folder parents, *notable* otherwise, T1134.002) |
| **Autostarts** | `persistence.autorun_unusual_path`, `persistence.startup_folder_program`, `persistence.lnk_target_mismatch` (*suspect*: a startup shortcut whose fields name different programs — shown as one, launched as another, T1547.009), `persistence.policies_run`, `persistence.windows_load`, `persistence.winlogon_hijack`, `persistence.winlogon_extra`, `persistence.ifeo_debugger`, `persistence.silent_process_exit`, `persistence.appinit_dlls`, `persistence.appcert_dlls`, `persistence.lsa_authentication_package`, `persistence.lsa_security_package`, `persistence.password_filter`, `persistence.boot_execute`, `persistence.cmd_autorun`, `persistence.print_monitor`, `persistence.netsh_helper`, `persistence.screensaver`, `persistence.accessibility_backdoor` (*critical*: an accessibility program the logon screen runs that is a copy of a shell, or names another program in its version resource, T1546.008), `privesc.uac_bypass_key` (*critical*: a command in a user's `ms-settings`, `mscfile`, `exefile\shell\runas`, `Folder` (with an empty `DelegateExecute`), wsreset or `App Paths\control.exe` key, or a per-user `%windir%` — run elevated by fodhelper, eventvwr, sdclt, wsreset or SilentCleanup without a UAC prompt, T1548.002; also from Sysmon's registry events) |
| **Services & scheduled tasks** | `persistence.service_unusual_path`, `persistence.service_script_host`, `persistence.service_unquoted_path`, `persistence.service_failure_command`, `lateral.service_in_windows_dir` (PsExec/Impacket; *notable* for Sysmon's own service binary), `persistence.scheduled_task_unusual_path`, `persistence.scheduled_task_hidden` (Tarrask), `persistence.scheduled_task_no_file`, `persistence.scheduled_task_unregistered` |
| **COM & WMI persistence** | `persistence.com_hijack_user_shadow` (a per-user CLSID overriding a machine one), `persistence.com_server_unusual_path`, `persistence.com_script_server` (`scrobj.dll` / script-host server), `persistence.com_treatas_redirect`; `persistence.wmi_script_consumer` (fileless `ActiveScriptEventConsumer`), `persistence.wmi_commandline_consumer`, `persistence.wmi_consumer_unusual_path`, `persistence.wmi_consumer`, `persistence.wmi_filter`, `persistence.wmi_subscription_active` (a binding — the persistence is live), `persistence.wmi_timer` (an `__IntervalTimerInstruction`/`__AbsoluteTimerInstruction`), `persistence.wmi_timer_filter` (a `__TimerEvent` filter — a schedule-based trigger); TypeLib hijacking: `persistence.typelib_script_moniker`, `persistence.typelib_unusual_path`, `persistence.typelib_user_shadow` |
| **Accounts & sessions** | `accounts.dollar_suffix_user`, `accounts.hidden_from_logon_screen`, `accounts.guest_enabled`, `accounts.password_not_required`, `sessions.remote_from_public_address` |
| **Network** | `network.lolbin_outbound`, `network.script_host_listener`, `network.unusual_path_outbound`, `network.script_host_outbound`, `network.direct_dns` (DNS sent straight to a public resolver, past the host's DNS client, T1071.004; Windows and Linux); module A's `ai.llm_callout`, `ai.llm_callout_unattributed`, `ai.llm_callout_unusual_path`, `ai.llm_dns_cache`; `ai.local_llm_client` (a program that isn't an AI client asking a local Ollama, LM Studio, GPT4All or Jan server for output — checked against the process actually listening; how LLM-orchestrated malware such as the PromptLock proof of concept writes its scripts), `ai.remote_llm_server` (an Ollama API on the internet); and from the DNS cache (`dnscache`), `network.dns_tunnel` (many data-like names under one domain); `network.doh_outbound` (a public DNS-over-HTTPS resolver's port 443, or DNS over TLS on 853, from a program that isn't a browser, resolver or DNS privacy tool, T1572; Windows and Linux), `network.unusual_path_listener` (a program in a temporary, download or public folder accepting connections: an implant's SOCKS proxy, port forward or relay; *notable* on loopback, T1090; Windows and Linux), `discovery.ldap_unusual_process` (LDAP, LDAPS or the global catalog to a domain controller from a sacrificial host or a program in a temporary folder; *notable* from PowerShell, script interpreters and programs outside the installed locations; directory enumeration such as SharpHound or a C2's net-enum, T1087.002; Windows, Linux and Sysmon 3) |
| **Execution evidence & modules** | `execution.shimcache_unusual_path`, `execution.prefetch_unusual_path`, `execution.amcache_unusual_path`, `modules.unusual_path`, `modules.clr_in_native_process` (the .NET Framework runtime loaded into a process whose image carries no CLR header: *suspect* in sacrificial hosts and programs in temporary folders, *notable* in wscript/cscript and for native programs outside Program Files and the Windows folder; execute-assembly and implants hosting the CLR, T1620; also from Sysmon 7 for the sacrificial hosts) |
| **Signature integrity** | `integrity.unsigned_system_binary` (a process image in System32/SysWOW64 that is unsigned or carries an untrusted signature; the finding quotes who that signature claims to be from) |
| **Kernel drivers (BYOVD)** | `persistence.malicious_driver` (*critical*: a driver LOLDrivers lists as malicious, loaded or installed, T1014), `privesc.vulnerable_driver_loaded` (a known vulnerable driver in the kernel, T1068), `privesc.vulnerable_driver_installed` (*notable*: registered, not loaded), `privesc.driver_unusual_path` (a driver loaded from a temp, download or world-writable directory), `defense.loaded_driver_file_missing` (*notable*: loaded, then its file deleted, T1070.004); the loading policy: `defense.driver_blocklist_disabled` (Microsoft's vulnerable driver blocklist switched off, T1685), `defense.code_integrity_weakened` (kernel code integrity off, test signing or kernel debugging on, T1553.006) |
| **Lateral movement & C2 traces** (`lateral`) | `network.c2_named_pipe` (a pipe named the way Cobalt Strike, a malleable profile, another framework or a known malware family names its pipes: *critical* for the defaults, *suspect* for profile names, T1071), `lateral.remote_exec_pipe` (PsExec, PAExec and CSExec at *notable*; RemCom, as Impacket's psexec uses it, at *suspect*, T1569.002), `privesc.potato_pipe` (*critical*: a pipe named after a path to another pipe, how PrintSpoofer and the potato exploits catch a coerced SYSTEM service, T1134.001), `cred.dump_tool_pipe` (*critical*: cachedump, lsadump, WCE, Koh), `lateral.impacket_output_file` (an output file Impacket's wmiexec, dcomexec or smbexec didn't get to delete, with the start of the output in the record), `network.portproxy_rule` (a port proxy: *suspect* when it relays to RDP, SMB, WinRM, LDAP, Kerberos, SQL or SSH, or to a public address, T1090.001), `network.mojo_pipe_impostor` (a pipe named like Chromium's Mojo pipes but not in Chromium's `mojo.<pid>.<tid>.<n>` form, or, from Sysmon 17, created by a program that isn't a Chromium-based browser or app: how C2 frameworks disguise SMB peer-to-peer pipes, T1036) |
| **Host defenses** (`defenses`) | `defense.defender_exclusion` (graded: a whole drive, a temporary, download or world-writable folder, an executable extension or a script host is *suspect*, anything else *notable*, T1685), `defense.defender_protection_off` (real-time, behaviour or script scanning off by preference or policy; cloud protection or tamper protection off at *notable*), `cred.wdigest_enabled` (*suspect*: WDigest set to keep passwords in clear text in LSASS, T1112), `cred.lsa_protection_off` (LSA protection switched off explicitly), `cred.restricted_admin_enabled` (RDP's Restricted Admin mode, which accepts a hash as a logon, T1550.002), `cred.ntlmv1_allowed` (`LmCompatibilityLevel` 2 or lower, T1557.001), `cred.dsrm_network_logon` (`DsrmAdminLogonBehavior` 2: the DC's DSRM administrator logs on over the network, T1098); AMSI: `defense.amsi_provider_hijacked` (Defender's provider CLSID registered to another DLL, T1685), `defense.amsi_provider_missing` (none registered while Defender is installed), `persistence.amsi_provider` (*notable*: a third-party provider, loaded into every script host; *suspect* from a user's profile or a temporary folder, T1546); .NET (from the registry environments, and each process's in `processes`): `defense.dotnet_etw_disabled` (`COMPlus_ETWEnabled=0`: .NET stops writing the ETW events EDR watches assemblies load by, T1685), `persistence.clr_profiler` (`COR_PROFILER`/`CORECLR_PROFILER`: a DLL loaded into every .NET process; *suspect* from a user's profile or temporary folder, T1574.012); protection levels: `defense.ppl_stripped` (*critical*: smss, csrss, wininit or services running unprotected, which only kernel tampering does; *suspect*: LSASS unprotected while `RunAsPPL` asks for protection, or Defender's engine without PPL-Antimalware, T1685) |
| **Event logs** | `defense.clear_event_logs` (Security 1102 / System 104), `eventlog.service_installed` (7045), `persistence.account_created` (4720), `persistence.admin_group_add` (4728/4732/4756 to a privileged group), `eventlog.powershell_suspicious_block` (4104), `eventlog.defender_detection` (Defender 1116/1117), Sysmon driver loads (event 6) matched against the vulnerable-driver list (the driver rules above) and `defense.unsigned_driver_loaded` (T1553.006), Sysmon process access (event 10) whose call trace starts in code no module backs: `defense.direct_syscall` (*critical* into LSASS, T1003.001), Sysmon pipe events (17, 18) against the `lateral` pipe names; `cred.pass_the_hash` (4624 logon type 9 through the Secondary Logon service: Mimikatz's `sekurlsa::pth`, Rubeus `createnetonly`, Cobalt Strike's `pth`; `runas /netonly` looks the same, T1550.002); Defender's own log: `defense.defender_protection_off` (5001, 5010, 5012, and 5007 switching a protection off), `defense.defender_exclusion` (5007 adding one, dated), `defense.defender_tamper_blocked` (5013); Sysmon's network events (3): `network.direct_dns`, `network.quic_outbound` (UDP 443 from a program that isn't a browser or a service that uses QUIC, T1071.001), `network.lolbin_outbound`; its DNS events (22), aggregated: `network.dns_tunnel` (*critical* from 100 names); remote threads (8): `memory.remote_thread_unbacked` (a thread started in memory no module backs; into LSASS, T1003.001), `memory.remote_thread_loadlibrary` (DLL injection, T1055.001); process tampering (25): `memory.process_tampering` (hollowing, herpaderping); registry events (12, 13): `privesc.uac_bypass_key`, even for a key deleted seconds later; Windows PowerShell's engine start (400): `defense.powershell_downgrade`; Code Integrity's log: `privesc.vulnerable_driver_blocked` (a LOLDrivers driver Windows refused to load, by the hashes the event records: a failed BYOVD attempt), `persistence.malicious_driver` for a listed malicious one, `privesc.vulnerable_driver_loaded` when the policy was only auditing, `defense.driver_load_blocked` (*notable*: any other driver refused), `cred.lsa_plugin_blocked` (a module LSA protection kept out of LSASS: mimilib, an SSP or password-filter backdoor, T1547.005) — plus the command-line rules above applied to 4688 command lines, 4104 script blocks, 7045 service ImagePaths and the actions of tasks registered or updated (4698, 4702), where Impacket's atexec task survives after the task itself is deleted; added for C2 tradecraft: `defense.indirect_syscall` (*critical*: Sysmon 10 into LSASS through an ntdll stub that unbacked code called directly, T1003.001), `defense.self_delete` (Sysmon 23/26: a process deleting its own executable, T1070.004), `network.doh_outbound` from Sysmon 3, `network.mojo_pipe_impostor` from Sysmon 17, `modules.clr_in_native_process` from Sysmon 7 (the .NET runtime loaded into a sacrificial host), `discovery.ldap_unusual_process` from Sysmon 3 |
| **Active Directory** (a domain controller's and a CA's logs) | `cred.dcsync` (*critical*: DS-Replication-Get-Changes-All used by an account that isn't a DC or Azure AD Connect, T1003.006), `cred.dcsync_machine_account` (a computer account that used Get-Changes-All and never showed up in the logs as a DC — learnt from which computers wrote KDC and directory events: *notable* from one DC's logs, *suspect* when the logs came from several DCs and it is none of them), `cred.kerberoasting` (RC4 service tickets to 4 or more user-account services within 15 minutes, *critical* from 10; where RC4 is off, AES tickets to 12 or more at *notable*, *suspect* from 25, T1558.003), `cred.asrep_roasting` (a TGT issued without pre-authentication; *suspect* when RC4, T1558.004), `cred.dpapi_backup_key` (*critical*: the domain's DPAPI backup key read, T1003.004), `cred.shadow_credentials` (a key credential added to an account, T1556), `privesc.rbcd_configured`, `privesc.constrained_delegation_configured` (T1098), `cred.spn_added_to_user` (*notable*: targeted Kerberoasting), `defense.dcshadow` (a DC's SPNs on a computer outside the Domain Controllers OU, T1207), `persistence.dcsync_rights_granted` (*critical*: replication rights granted on the domain to a non-default trustee), `persistence.adminsdholder_modified`, `persistence.domain_acl_changed` (the domain opened with WRITE_DAC), `persistence.sid_history_added` (*critical* for a privileged SID, T1134.005), `persistence.dsrm_password_set`, `cred.computer_certificate_logon` (PKINIT as a computer: PetitPotam + ESC8, T1649), `privesc.certificate_sid_mismatch` (the KDC refused a certificate whose SID isn't the account's), `privesc.adcs_alternate_identity` (a requester-supplied SAN naming another user: ESC1/ESC6, Certipy `req -upn`), `privesc.adcs_application_policies` (ESC15, CVE-2024-49019), `privesc.adcs_vulnerable_template` (an ESC1-shaped template; changed into that shape, ESC4), `privesc.reflection_dns_record` (*critical*: a DNS record named with a marshalled target-info blob, CVE-2025-33073, T1187) |
| **Kerberos tickets** (`kerberos`) | `cred.golden_ticket` (*critical*: a TGT valid for more than a week; *suspect* over a day, T1558.001), `cred.rc4_tgt` (overpass-the-hash or a forged ticket; *suspect* when other tickets are AES, T1550.002), `cred.pass_the_ticket` (another account's TGT in a session, T1550.003), `cred.kerberos_ticket_anomaly` (*notable*: times that run backwards) |
| **Known implants** (`implants`) | `malware.nik_c2` (*critical*: a program holding NIK C2's own strings — the AI-enabled Go RAT Cisco Talos described in October 2026 — running from outside the Windows and Program Files folders or sitting where it copies itself; the finding says it is marked critical and not to kill it, T1071.001), `malware.nik_c2_artifact` (*critical*: its bootkit placeholder, or its lock screen's page and batch file, in a temporary folder; *suspect* for other pairs of its staged files, or a copy of the master boot record), `malware.lattice_agent` (*critical*: a program holding Project Lattice's own strings, its agent or team server, Windows or Linux, running or dropped, T1071.001) |
| **AI agents** (`aiagents`) | `ai.mcp_server_unusual_path` (an MCP server started from a temporary or download folder), `ai.mcp_server_remote_code` (*notable*: fetched from a URL or git at each start, T1195.002), `ai.mcp_server_url` (a bare public IP; plain HTTP at *notable*), `ai.mcp_server_env_injection` (an env block that preloads a library, runs a startup script or hook, or loads a module or agent: *notable*, *suspect* for a preload library or anything loaded from a temporary folder, T1574), `ai.agent_hook_unusual_path` (a Claude Code hook running code from a temporary folder), `ai.hidden_instructions` (*critical*: Unicode tag characters or variation-selector smuggling in an instruction or configuration file, decoded, T1698 Indirect Prompt Injection; bidirectional controls and zero-width characters at *suspect*, T1027) — plus the command-line rules on every MCP command and hook |
| **Logon sessions** (event log) | `logon.remote_interactive` (4624 type 10 / RDP — suspect from a public source address, T1021.001), `logon.network_external` (4624 type 3 from an external address, T1021), `logon.failed_external` (4625 from an external address, T1110) |
| **Correlation** (event log × live state) | `correlate.service_installed_absent` (a 7045 service install with no matching live service — installed then removed, T1070.009), `correlate.task_registered_absent` (a 4698/106 task registration with no matching live task — deleted or hidden, T1070.009); and the `defense.clear_event_logs` finding is annotated with the surviving record-id/time range left by the clear. Independent of the event log: `correlate.task_comhandler_hijacked` (a scheduled task whose `IComHandlerAction` CLSID matches a COM registration `comhijack` flagged — schedule meets hijacked object, T1546.015) |
| **Sigma** (`-sigma`) | `sigma.<rule>` for each matching Sigma rule, carrying the rule's level (→ severity) and first `attack.t*` tag (→ technique) — the analyst's own detections, run beside the built-in ones |
| **Linux processes & modules** | `process.unusual_exec_path` (`/tmp`, `/dev/shm`, a hidden home dir), `process.deleted_binary` (self-deleting, T1070.004), `process.memfd_exec` (fileless, T1620), `process.kthread_masquerade` (a userland task named like `kworker/…`, T1036.004), `process.binary_replaced` (*notable*: the executable was replaced on disk — usually an upgrade pending a restart, T1554); `modules.unusual_path` (T1574.006), `modules.deleted_file`, `modules.memfd_exec`, `modules.replaced_on_disk` (*info*: upgraded system libraries) |
| **Linux network** | `network.shell_listener` (a shell or netcat listening: bind shell), `network.shell_outbound` (a shell or netcat talking to a public address: reverse shell), `network.interpreter_listener` / `network.interpreter_outbound` (*notable*: an interpreter as a server or client), `network.unusual_path_outbound` — judged by the process name *and* its executable's name, so a reverse shell run as `./update.sh` is still a shell, and a client connected to a local server isn't counted as outbound; `network.doh_outbound` and `network.unusual_path_listener` as on Windows |
| **Linux command lines, persistence & accounts** | `exec.download_pipe_shell` (`curl … \| sh`, and a download run through substitution: `bash -c "$(curl …)"`, `eval "$(wget -qO- …)"`, `bash <(curl …)`), `exec.reverse_shell` (`/dev/tcp`, `nc -e`, socat `EXEC`, interpreter one-liners), `exec.base64_decode`, `exec.chmod_suspicious`, `persistence.ssh_authorized_keys`, `persistence.cron_install`, `persistence.shell_profile`, `persistence.boot_or_preload`; `persistence.ld_preload`, `persistence.unusual_path` (cron, systemd units and drop-ins, rc.local, XDG autostart); `accounts.uid0_nonroot`, `accounts.empty_password` (from `/etc/shadow`, or an empty `/etc/passwd` password column), `accounts.passwd_hash` (*suspect*: a password hash kept in world-readable `/etc/passwd`, T1136.001), `accounts.system_account_login_shell`, `accounts.duplicate_uid`, `accounts.root_equiv_group` (`docker`, `lxd`, `incus-admin`, `libvirt`, `disk`; *suspect* when it is the account's primary group, which `/etc/group` doesn't list), `accounts.shadow_group` (*notable*: a user who can read `/etc/shadow`, T1003.008), `accounts.privileged_primary_group` (a user whose primary group is `root`, `sudo`, `wheel` or `admin`); anti-forensics: `defense.clear_linux_logs` (wiping `/var/log`, `journalctl --vacuum-*`, T1685.006), `defense.clear_shell_history` (T1070.003), `exec.c2_shell_recon` (*notable*: `sh -c` host discovery with silent fallbacks, `whoami 2>/dev/null \|\| id -un`, or three or more discovery commands in one shell: a C2 agent's host fingerprint, T1082) |
| **Linux rootkits & backdoors** (`rootkit`, `autoruns`) | `defense.hidden_process` (*critical*: a process that answers at `/proc/<pid>` but is filtered out of the listing, T1014), `defense.hidden_socket` (*critical*: a socket netlink lists and `/proc/net` leaves out, T1014), `persistence.pam_module` (a PAM module loaded from outside the PAM directories; *critical* from a temporary folder, T1556.003), `persistence.pam_module_modified` (*critical*: a PAM module that differs from its Debian package's copy), `persistence.pam_module_unowned` (*notable*), `persistence.pam_exec` (*suspect* with `expose_authtok`: a password logger), `persistence.sudo_nopasswd` (anything without a password: *notable* for a person or admin group, *suspect* for a service account or unknown name, *critical* for `ALL`, T1548.003), `persistence.udev_run` (a udev rule running a script, or a program outside the system's directories, as root, T1546) |
| **Linux kernel modules & eBPF** | `persistence.kmod_hidden` (*critical*: loaded per `/sys/module` but missing from `/proc/modules`, T1014), `persistence.kmod_forced`, `persistence.kmod_unsigned` (*suspect* when it also loads at boot), `persistence.kmod_out_of_tree`, `persistence.kmod_boot_unknown` (set to load at boot but not in the running kernel's module tree), `persistence.modprobe_hook` (an `install`/`remove` command, T1547.006), `kernel.tainted`; `persistence.ebpf_write_user` (`bpf_probe_write_user`, T1014), `persistence.ebpf_override_return`, `persistence.ebpf_send_signal` |
| **Linux journal** (`journald`) | `logon.ssh_bruteforce` (T1110.001), `logon.ssh_bruteforce_success` (*critical*: a logon after ten or more failures from the same address, T1110), `logon.ssh_external` (*suspect* for a root password logon, T1021.004), `privesc.sudo_denied`, `privesc.sudo_auth_failure`, `privesc.su_failed` (T1548), `persistence.account_created` (*critical* for a new UID 0, T1136.001), `persistence.admin_group_add` (to `sudo`, `wheel`, `docker`, … T1098), `persistence.password_changed` (root), `persistence.kmod_unsigned_loaded` and `persistence.ebpf_write_user` from the kernel's own warnings, `defense.log_spoofing` (*notable*: a message naming one of those sources that another process sent, T1036) — plus the command-line rules on sudo and cron commands |
| **Memory** (opt-in) | `yara:<rule>`, `memory.pe_in_private` (reflective/manual-mapped PE), `memory.elf_in_anonymous`, `memory.memfd_exec`, `memory.deleted_file_exec`, `memory.replaced_file_exec` (*info*: a system library replaced by an upgrade); image integrity: `memory.image_code_modified` (code overwritten after mapping — module stomping, T1055; *critical* from 16 KiB), `memory.image_header_mismatch` (the mapped image was replaced — hollowing and its relatives, T1055.012), `memory.image_exec_outside_code` (executable pages outside a module's code sections — stomping into a data section; *critical* when a payload was written there), `memory.image_file_unavailable`, `memory.image_inline_patch` (short patches: hooks), `defense.amsi_patched` (T1685), `defense.etw_patched` (T1685); exception hooks (Windows): `defense.amsi_hwbp` and `defense.etw_hwbp` (*critical*: a hardware breakpoint on AMSI or ntdll's ETW event writers, the patchless bypass), `memory.hardware_breakpoint` (*notable*: any other armed breakpoint), `memory.veh_unbacked` (*critical*: a vectored exception or continue handler in memory no image file backs, T1055); system calls (Windows x64): `defense.direct_syscall` (a thread in a system call made outside ntdll and win32u, T1106: *critical* from injected memory or a second ntdll), `defense.indirect_syscall` (a call through ntdll that returns into injected code), `defense.syscall_return_nonexec` (*critical*: one that returns into non-executable memory, as sleep obfuscation leaves it), `memory.syscall_stub` (direct, indirect and jumper stubs in memory no image backs), `defense.ntdll_second_copy` (ntdll mapped again to call around hooks, T1685), `defense.syscall_hwbp` (a hardware breakpoint on a system-call stub); threads (Windows): `memory.thread_start_unbacked` (*critical*: a thread started in memory no image backs, T1055), `memory.thread_start_loadlibrary` (a thread started at LoadLibrary, CreateRemoteThread DLL injection, T1055.001), `memory.thread_start_spoofed` (a start address inside a function rather than at its start, T1036), `memory.stack_unbacked` (a waiting thread's stack passes through code no image backs and no runtime registered as JIT code: a sleeping beacon, T1055), `defense.stack_return_nonexec` (*critical*: a frame in memory that isn't executable now, as a sleep mask leaves it, T1027), `defense.stack_frame_no_call` (a return address that follows no call: a spoofed frame, T1036), `defense.stack_jmp_gadget` (a return address on a `jmp [rbx]`-style gadget, SilentMoonwalk's desync, T1036), `defense.stack_truncated` (a stack that ends at a frame that isn't where threads begin: a zeroed return address, T1036), `defense.stack_fake_thread_start` (BaseThreadInitThunk appearing to call a Windows API in a module the thread didn't start in: forged thread-start frames, T1036), `defense.stack_call_mismatch` (the first return address above a system call follows a call to something else: a call-preceded gadget, T1036); beacon configurations: `memory.cobalt_strike_config` (*critical*: a Cobalt Strike configuration, packed or a running beacon's settings table, decoded), `memory.havoc_config` (*critical*: a whole Havoc Demon payload's configuration, decoded); and module B's `prompt.*`, `api.*`, `model.*` and `secret.*` (below) |
| **Endpoint intelligence** (`-intel`) | `intel.tor_endpoint` (a remote address that is Tor infrastructure, T1090.003), `intel.anonymizer_endpoint` (a known anonymising VPN/proxy, T1090.002) — from the offline ASN/country/category attribution of the run's public remote addresses |

**False-positive discipline.** Path heuristics grade locations: temporary,
download and world-writable directories are *high* risk, `ProgramData` and
drive roots *low* (a lower severity). Microsoft Defender's own home under
`ProgramData` is trusted. A path in an ordinary program's arguments (a log
file) is ignored; in a proxy host's arguments (`rundll32 C:\Users\Public\x.dll`)
it's the payload and is judged. `%TEMP%`-style references are resolved before
judging, so they can't hide a location. lrng never judges itself or its
sidecar, wherever you run it from.

`summary.top_findings` lists the most severe findings with pointers back to
their records, and a short summary is printed to stderr after every run.

---

## The two AI modules

### Module A — runtime LLM-callout detection (Go, `internal/aidetect`)

At run start it resolves the API hostnames of ~30 commercial LLM inference
providers (OpenAI, Anthropic, Google, Hugging Face, Mistral, Groq, DeepSeek,
xAI, Alibaba Qwen, NVIDIA, …), all at once with a 3-second limit per lookup,
so a network-contained host can't stall the run. It then checks each TCP
connection's remote address against that set — and, with DNS correlation, its
hostname, which also matches regional/per-tenant endpoints (Azure OpenAI and
AI Foundry, AWS Bedrock, Vertex AI).

| Situation | Finding |
|---|---|
| Script host or LOLBin (`powershell.exe`, `rundll32.exe`, `python.exe`, …) → LLM endpoint | `ai.llm_callout`, **critical** |
| Any other process not on the allowlist → LLM endpoint | `ai.llm_callout`, suspect |
| Allowlisted *name* (`chrome.exe`, `code.exe`, …) running from a temp/user-writable path → LLM endpoint | `ai.llm_callout_unusual_path`, suspect |
| Closed connection with no owning process (`TIME_WAIT`, PID 0) → LLM endpoint | `ai.llm_callout_unattributed`, notable |
| DNS cache holds an LLM endpoint name (`dnscache`) | `ai.llm_dns_cache`, notable |

It's a heuristic and says so. Know its limits before you rely on it:

- **Shared infrastructure.** Public LLM APIs sit behind shared CDNs and their
  IPs churn, so a match is a lead for an analyst, not a verdict.
- **Point-in-time.** It sees connections that exist at collection time. An API
  call that finished more than a few minutes ago is gone from the table (the
  DNS cache remembers longer — select `dnscache`).
- **DNS filtering.** If a provider resolves to a loopback, private or
  unspecified address (typical of DNS filters that block AI APIs), that answer
  is ignored and listed in the collector's `meta.non_public_answers_ignored`.

`results[].meta` for the network collector reports exactly what the detector
had to work with (hosts resolved, IPs loaded, failures), so "no findings" can
be told apart from "nothing to match against".

### Module B — embedded prompt-artifact scanner (Rust, `sidecar-rs/src/prompts.rs`)

Binary-safe pattern matching over a file or live memory for: prompt-injection
phrasing, system-role scaffolding, chat-API JSON shape (`"role":"system"`,
`"messages":[`, sampling params), model identifiers (GPT, Claude, Gemini,
Llama, Mistral, DeepSeek, Grok, Qwen, gpt-oss), provider endpoints (the same
list as module A), and API keys (OpenAI, Anthropic, Google, Hugging Face,
Groq, xAI, OpenRouter and other OpenAI-compatible hex keys).

- **ASCII and UTF-16LE.** Windows binaries and .NET assemblies store most
  string literals as UTF-16LE, so the scanner reads the input three ways (raw,
  and UTF-16LE at even and odd offsets) and tags each hit with its `encoding`.
- **Keys must look random.** Key matches need digits and letters (mixed case
  for base62 keys), which filters out look-alikes such as
  `sk-learn-preprocessing-pipeline`.
- **Secrets never leak.** Every key inside any hit's context snippet is
  redacted, including a key that merely sits next to another rule's match.
- **Bounded.** Files are read up to 64 MiB, never more, and are flagged
  `truncated` beyond that.

Each hit carries an offset, encoding, sanitized context, severity, ATT&CK
technique where one fits (`prompt.injection` is T1698, Indirect Prompt
Injection: instructions planted for an AI to read, including ones aimed at
AI-based defenses), and confidence. A run returns an aggregate score
(each rule counted once) and a verdict. Rule ids: `prompt.injection`,
`prompt.system_role`, `prompt.ai_disclaimer`, `api.chat_schema`,
`api.messages_array`, `api.sampling_params`, `api.endpoint`,
`model.identifier`, `secret.openai_key`, `secret.anthropic_key`,
`secret.google_key`, `secret.huggingface_token`, `secret.groq_key`,
`secret.xai_key`, `secret.openai_compatible_key`.

---

## Memory scanning (YARA)

The sidecar scans live process memory with
[YARA-X](https://virustotal.github.io/yara-x/), VirusTotal's pure-Rust YARA,
so the code reading attacker-controlled memory stays memory-safe end to end.

```powershell
.\lrng.exe -yara .\rules -out E:\case42\HOST01.json      # default collectors + memory
.\lrng.exe -collectors memory -yara .\rules -mem-pids 4242,5120
.\lrng.exe -mem-scan 4242 -yara .\rules                  # one process, to the console
```

**How it works.** For each process the sidecar opens the target read-only
(`PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`, and each of its threads with
`THREAD_GET_CONTEXT`: nothing that writes), walks its
committed, readable regions with `VirtualQueryEx`, reads them in 16 MiB
chunks (with a 4 KiB overlap so nothing straddling a chunk boundary is
missed), and feeds each chunk to a YARA block scan *at its virtual address*.
This is the same model as `yara rules.yar <pid>`: rule conditions are
evaluated across the whole process, and match offsets are virtual addresses.
Each hit reports the region it's in: base, size, protection (`RX`, `RWX`, …),
type (`image` / `mapped` / `private`) and backing file (as a drive-letter
path). Private `RWX` memory holding a match is exactly what to look at first.

**Memory heuristics (no rules needed).** The start of every executable region
no image file backs is checked for a PE header (`memory.pe_in_private`,
including headers whose `MZ` was erased) — the footprint of reflective DLL
injection and manual mapping. On Linux, anonymous executable ELF images,
executable `memfd` mappings and executable mappings of deleted files are
flagged. Per-process counts of unbacked executable and RWX regions are in the
record.

**Image integrity (no rules needed).** Code mapped from an image file should
stay what the file says, so before the YARA walk (with up to a third of the
per-process budget) the sidecar compares them. On Windows, each loaded
module's executable sections are compared with its file on disk after
applying the base relocations the loader applied (the import table is masked,
and the `fothk` section of function-override thunks, which the loader rewrites,
is left out and counted under `skipped`), and its header's identity fields with
the file's; on Linux, each executable
file mapping is compared with `/proc/<pid>/map_files/…` — the very inode that
was mapped, so a package upgrade can't look like tampering. Differences are
merged into change sites and judged by length: a long run is code rewritten in
place (`memory.image_code_modified`); short ones are patches, reported together
at low severity (`memory.image_inline_patch`) since security products hook
code too (the .NET runtime, which rewrites its own GC write barriers, is named
as expected) — except in `amsi.dll` (`defense.amsi_patched`) and at ntdll's ETW
event writers (`defense.etw_patched`), named by export. A header that no longer
matches its file is `memory.image_header_mismatch`. Stomping doesn't have to
overwrite the code: a payload written into a data section, the headers or
past the last section, and those pages made executable, leaves `.text` intact.
So on Windows every executable page of a loaded module is also placed against
the file's layout, and any outside the sections the file marks as code is
`memory.image_exec_outside_code` — *critical* when the bytes there differ from
the file (a payload was written), *suspect* when only the protection changed.
Recent Windows builds map an executable page of their own just past the end of
every image with a `fothk` section, the same in every module; each copy is
judged against the others in the process, so one that differs from a copy two
or more modules share is reported (*critical*) and matching ones are counted
under `skipped`. (On the Windows build CI runs, that page can't even be made
writable from user mode.)
(On Linux every executable mapping is compared already, wherever it lies.)
Classic hollowing into private memory is `memory.pe_in_private` above. The PE reader is checked
byte-for-byte against [pefile](https://github.com/erocarrera/pefile) on real
compiler-built images (`LRNG_PE_SAMPLES`, `sidecar-rs/scripts/pe_golden.py`) —
code sections, data sections and headers alike — and CI runs it against the
real Windows loader, rewriting code and stomping a data section in a live
module and requiring both to be found at their addresses.

**Exception hooks (no rules needed, Windows).** A *patchless* AMSI or ETW
bypass changes no code, so image integrity has nothing to compare: it puts a
hardware breakpoint (a debug register, `Dr0`–`Dr3`) on `AmsiScanBuffer` or
`EtwEventWrite`, and a vectored exception handler (VEH) it registered catches
the breakpoint and skips the function. Both halves can be read from outside.
The sidecar briefly suspends each accessible thread to read its debug
registers with `GetThreadContext`, then releases exactly its own suspension
before any memory inspection. It preserves pre-existing suspensions and skips
its own calling thread. Acquisition failures are coverage gaps and make the
memory report partial. It names what each armed
breakpoint sits on by image and export, and reports one on `amsi.dll` code as
`defense.amsi_hwbp` and one on ntdll's ETW event writers as `defense.etw_hwbp`
(lower when a debugger is attached; debuggers set breakpoints too), and any
other as `memory.hardware_breakpoint`. It also walks ntdll's two lists of
vectored handlers (exception and continue handlers). They sit at the same
address in every process of one architecture, because ntdll is mapped once
per boot, and the sidecar finds them by registering a no-op handler of each
kind in itself, following it to its list's head and removing it again. Each
list is read twice and checked link by link, so one changing underneath isn't
misread, and every handler is decoded with the process's pointer cookie. Windows
gives out another process's cookie (`DecodeRemotePointer`) only to a handle
with more than read access, which lrng never asks for, so the cookie is read
from the copy ntdll keeps in its own data, found the same way. A handler that
points into executable memory no image file backs is `memory.veh_unbacked`:
injected code handling its own exceptions, as patchless hooks and sleep
obfuscation do. Handlers in images (the .NET runtime registers some, and so
does every Rust program, for stack overflows) are listed in
`exception_hooks.handler_modules`. A
32-bit process's handlers live in its own 32-bit ntdll and aren't walked by
the 64-bit sidecar (its debug registers still are). CI plants a handler on
both lists and breakpoints on `AmsiScanBuffer`, `EtwEventWrite` and `Sleep` in
a test process and requires each to be found, and requires a clean live
PowerShell to show none.

**System calls (no rules needed, Windows x64).** Normal system-service calls
typically enter the kernel through ntdll.dll and win32u.dll, one small stub per system
service (and, in a 32-bit process, WoW64's wow64cpu.dll and wow64win.dll, which
make the calls WoW64 dispatches and the win32k ones themselves), and EDR
products hook those stubs. Malware goes around them in a few
ways, and some leave indicators a point-in-time look can see. A thread blocked
in a system call has its instruction pointer just past the `syscall` it ran
and its stack pointer at the address the stub returns to (read with the same
supported context capture as the debug registers). Both the initial capture
and the later register recheck use brief suspend/read/resume sequences. A
failed recheck is recorded separately from a thread that moved; the candidate
finding is discarded and coverage is partial. A thread is reported only if
its registers and that address read the same a second time, so a busy thread
caught on its way back from a short call isn't judged on a stack it has
already reused. The sidecar reports:

- a thread whose `syscall` is outside ntdll and win32u: `defense.direct_syscall`
  (*critical* from memory no image backs or from a second ntdll; *suspect* from
  another module; *notable* from a byte-for-byte copy of ntdll's stub, which
  Chromium's sandbox keeps for the calls it intercepts);
- one whose `syscall` is ntdll's but whose stub returns into executable memory
  no image backs: `defense.indirect_syscall`;
- one that returns into memory that isn't executable, or where nothing is
  mapped: `defense.syscall_return_nonexec` (an implant hidden while it sleeps,
  or a forged stack);
- the stubs themselves, in executable memory no image backs, whether a thread is
  in one or not: `memory.syscall_stub` (direct ones, ones that jump to a
  `syscall` instruction in ntdll, and register "jumpers"). Hook trampolines,
  which jump back into the middle of ntdll's stub rather than to its `syscall`,
  and copies of ntdll's stubs are counted in the record's `syscalls` metadata,
  not reported;
- ntdll mapped a second time, as an image (found by its export directory's
  name, so a renamed copy counts) or as an executable view of its file:
  `defense.ntdll_second_copy`;
- a hardware breakpoint on one of ntdll's system-call stubs:
  `defense.syscall_hwbp`.

ntdll's own stubs are read from its file on disk, where no hook reaches them,
to name each call and to recognise copies. The event log adds the history:
a Sysmon process-access event (10) whose call trace starts in code no module
backs opened its target with a direct syscall (*critical* when the target is
LSASS). The following table maps representative technique families to candidate
indicators; it is not a guarantee for every tool version or invocation:

| Technique | What reports it |
|---|---|
| Direct syscalls: SysWhispers 1 and 2, SysWhispers3 (direct mode), Hell's Gate, Halo's Gate, Tartarus' Gate, FreshyCalls | `defense.direct_syscall` while a thread is in one; `memory.syscall_stub` for the stub in memory; Sysmon 10 for process access |
| Indirect syscalls: SysWhispers3's jumper, RecycledGate, HellsHall, C2 frameworks' indirect modes | `defense.indirect_syscall`; `memory.syscall_stub` (indirect and jumper stubs) |
| Hardware-breakpoint syscalls: TamperingSyscalls, LayeredSyscall | `defense.syscall_hwbp`, and `memory.veh_unbacked` for their exception handler |
| Heaven's Gate (64-bit calls from 32-bit code) | `defense.direct_syscall`, from the thread's 64-bit context; `memory.syscall_stub` |
| Unhooking with a fresh ntdll (from disk or KnownDlls) | `defense.ntdll_second_copy`; calls made from it are `defense.direct_syscall` |
| Sleep obfuscation (Ekko, Foliage, Zilean), waiting in a system call from hidden code | `defense.syscall_return_nonexec`, or `defense.stack_return_nonexec` when the hidden code is further up the stack (below) |

The gates differ in how they find a service number when ntdll is hooked; that
lookup alone does not establish which technique ran. These are bounded
snapshots, not a record of every call: short calls, unfamiliar stub layouts,
unreadable memory and plausible spoofed stacks can be missed. JIT exceptions
also trade detection coverage for fewer false positives. A finding named
`defense.indirect_syscall` can also mean injected code calling an ordinary
Native API; it does not identify a framework or prove a hook was bypassed. CI
plants inert stubs of each shape (never run), poses suspended threads as
stopped in direct, copied and indirect calls, maps ntdll twice, and requires
each to be reported at the right address and a clean live PowerShell to show
none.

**Threads and their stacks (no rules needed, Windows x64).** Windows records
the routine each thread was created to run, and the sidecar reads it for every
thread (`NtQueryInformationThread`). A thread started in memory no image backs
is `memory.thread_start_unbacked` (CreateRemoteThread or NtCreateThreadEx into
shellcode); one started at LoadLibrary is `memory.thread_start_loadlibrary`
(the classic DLL injection, still running); one started inside a module's
function rather than at its start is `memory.thread_start_spoofed` (a start
address chosen to look like system code, as Cobalt Strike's process-inject
`CreateThread "ntdll!RtlUserThreadStart+0x42"` option does).

Then each thread blocked in a system call has its stack walked, frame by
frame, the way Windows' own `RtlVirtualUnwind` does it: with each module's
unwind data, read from its file on disk. The first return address is the
system-call checks'; the walk goes on from there. Code no image backs that
waits on the call from further up is `memory.stack_unbacked`: a beacon that
called `Sleep` or `WaitForSingleObject` from injected memory looks exactly
like that, however it made the call. A frame in memory that isn't executable
now is `defense.stack_return_nonexec`, which is what a sleep mask leaves
while the implant waits. A return address that doesn't follow a call
instruction is `defense.stack_frame_no_call`: it was forged so the stack looks
ordinary. One that lands on an indirect jump through a register calls preserve
(`jmp qword ptr [rbx]` and its kin) is `defense.stack_jmp_gadget`: the gadget a
desynchronising spoofer returns through. The first return address above the
system call must also follow a call that leads to the stub the thread is
blocked in: directly, through an import or thunk, or by a tail jump in the
function it calls. One that follows a call to another system call, or to a
function that can't jump on to that stub, is `defense.stack_call_mismatch`: an
address picked because a call precedes it (a call-preceded gadget), the way
CET-aware spoofers and indirect system calls that borrow another API's return
site pass the follows-a-call check. It is judged only when the call's bytes
leave no doubt (a direct call or an import, not a call through a register) and
the called function is in the caller's own module or the system's core DLLs,
with unwind data and no indirect jump. A walk that reaches the end of the
stack (a zero return address) anywhere but where threads begin (ntdll's thread
and fiber starts, the WoW64 layer) is `defense.stack_truncated`: a return
address zeroed so the walk stops short of the caller. And a frame that
BaseThreadInitThunk appears to have called which is a Windows API in a module
the thread didn't start in is `defense.stack_fake_thread_start`: thread-start
frames forged beneath the real caller. JIT code is where .NET, browsers' script engines and Java run, and
it isn't an image. Runtimes register their code ranges with ntdll so exceptions
and debuggers can unwind them, so the sidecar reads that list (its head is at
the same address in every process) and counts frames there instead of judging
them. The same list spares managed code that calls an Nt function directly
from `defense.indirect_syscall`. A finding is kept only if the thread's
registers and the slot it came from read the same a second time.

| Technique | What reports it |
|---|---|
| Sleeping beacons (Cobalt Strike, Havoc, Sliver shellcode waiting in `Sleep` or `WaitForSingleObject`) | `memory.stack_unbacked` |
| Sleep masks that hide the implant while it waits (Ekko, Zilean, Foliage, Cobalt Strike's sleep mask) | `defense.stack_return_nonexec`; `memory.thread_start_unbacked` (*suspect*) when the thread started there too |
| Thread-start spoofing (a start address inside a system function) | `memory.thread_start_spoofed` |
| Call-stack spoofing with gadget frames | `defense.stack_frame_no_call`, `defense.stack_jmp_gadget` (SilentMoonwalk's desync), or `memory.stack_unbacked` for the frame it couldn't hide |
| Call-preceded gadgets (a return site borrowed from another call) | `defense.stack_call_mismatch` |
| Stack truncation (ThreadStackSpoofer) | `defense.stack_truncated` |
| Synthetic thread-start frames under the real caller | `defense.stack_fake_thread_start` |
| CreateRemoteThread / NtCreateThreadEx injection | `memory.thread_start_unbacked`; `memory.thread_start_loadlibrary` for DLL injection |

Spoofing that builds every frame from real return addresses after real calls,
and ends where threads begin, unwinds cleanly and isn't caught by this. CI walks
a real waiting thread with both this unwinder and `RtlVirtualUnwind` and
requires the same frames. It then runs a thread that waits from a page no image
backs (it only calls `WaitForSingleObject`), makes that page non-executable
while it waits, registers it as JIT code, parks threads at LoadLibraryW and
inside `RtlUserThreadStart`, and poses threads with a return address that
follows no call, one on a `jmp [rbx]` gadget found in kernelbase, one whose
stack ends after `WaitForSingleObjectEx`, one in `NtWaitForSingleObject`
returning to `SleepEx`'s real return site (which follows a call to
`NtDelayExecution`), and a copy of the stack of a thread really started at
`SleepEx` (itself not judged) under a thread that started in the test's own
code; each must be reported, or not, as described. The live
gates scan a 64-bit and a 32-bit PowerShell, where nothing may be reported.

**Beacon configurations (no rules needed).** Memory no image backs is searched
for the configuration of the two C2 frameworks intruders run most, and what is
found is decoded into the finding and into structured values the report keeps
(`extracted`) and the IOC export reads (their C2 hosts). Cobalt Strike's comes
in two shapes: the packed settings a payload carries (big-endian TLV entries,
XOR-encoded with 0x2e for version 4 or 0x69 for version 3, or decoded), and the
table a running beacon builds from them on its heap (a slot per setting,
64- or 32-bit, whose data settings point at their buffers, which are read too —
the structure BeaconEye looks for). A candidate is kept only if it holds
together: a beacon type Cobalt Strike has, a port, a sleep, and a C2 setting
that reads as text or a pipe. Decoded: C2 hosts and URIs, port, sleep and
jitter, watermark, user agent, POST URI, spawn-to processes, pipe name, kill
date, proxy, host header and DNS resolver. Havoc's Demon carries its
configuration packed as plain little-endian fields, which a running Demon wipes
once it has read them; so what is found is a Demon payload still whole in
executable memory (the buffer an injector wrote and the loader mapped from, or
a payload staged and not yet run), parsed field by field against the values
Havoc's builder can write: HTTP(S) hosts and ports, URIs, user agent, headers
and proxy (its credentials are never reported), or the SMB pipe; sleep, jitter,
sleep obfuscation and spawn-to. A sleep mask that encrypts the beacon's memory
between check-ins, or a custom loader that keeps neither form, hides a
configuration from this; the stack checks above still see the thread. CI runs
the test binary as a target holding both Cobalt Strike shapes (and, on
Windows, a Havoc payload in executable memory) and requires every C2 host back
out of the scan.

**Rules.** Pass `-yara` a `.yar`/`.yara` file or a directory (searched
recursively). Each file gets its own namespace, so rule names from different
sets can't collide. Rule files that fail to compile are listed in
`meta.yara.rules_failed` and counted as collector errors instead of being
dropped silently. Severity, confidence and ATT&CK technique come from rule
metadata when present (`severity`, `score`, `mitre_attack`), so you can tune
them in your rules.

**What can't match in memory.** In block mode, as in classic YARA process
scanning, modules (`pe`, `hash`, …), `uint32()`-style reads and `filesize`
are undefined. String, hex and regex rules work fully. Files that import
modules are listed in `meta.yara.module_imports`.

**Module B in memory.** Unless `-mem-no-prompts` is given, every chunk also
goes through the prompt-artifact scanner (ASCII and UTF-16LE, keys redacted).
Expect more noise than on files: environment blocks and browser memory often
contain LLM endpoints or model names legitimately.

**Bounded and partial-safe.**

| Flag | Default | Meaning |
|---|---|---|
| `-mem-budget` | 60s | time per process; past it the result is `partial` with `stopped_early` |
| `-mem-timeout` | 15m | the whole memory collector |
| `-mem-workers` | 2 | sidecars scanning in parallel (each compiles the rules once) |
| `-mem-pids` | all | only these PIDs |
| `-mem-no-prompts` | off | skip the prompt-artifact scan (roughly 5× faster); YARA, the heuristics and image integrity still run, so `-collectors memory -mem-no-prompts` alone is a quick integrity sweep |
| `-mem-include-lsass` | off | scan `lsass.exe` too |

Results stream back per process, so a timeout keeps everything already
scanned. Every process gets a record (`scanned`, `partial`, `skipped`,
`access_denied`, `not_found`, `not_reached`) with bytes scanned and
coverage, so gaps are visible.

**Safety defaults.**
- **No raw memory in the report.** YARA hits carry rule names, pattern
  identifiers and addresses, never matched bytes. Module-B snippets are the
  same sanitised, key-redacted text used for files.
- **`lsass.exe` is skipped** unless `-mem-include-lsass` is given. Reading it
  trips Defender/EDR credential-theft protection and pulls credential material
  into the scanner's buffers. Scan it on purpose, not by default.
- **lrng never scans itself or its sidecars.** Its own memory contains the
  very strings its rules look for.
- **Protected processes** (PPL: Defender, `csrss.exe`, LSASS with RunAsPPL)
  can't be opened even when elevated; they're recorded as `access_denied`.

**Throughput** (release build, 400 MB process, Linux test host): YARA only
≈1.4 GB/s; YARA plus the prompt scan ≈240 MB/s.

The same scanner works on Linux through `/proc/<pid>/mem` (as root), which is
also how it's tested end to end.

---

## Sigma rules

`-sigma` evaluates [Sigma](https://sigmahq.io) detection rules against every
parsed event, beside the built-in detections, in both live and offline
(`-evtx`) runs. A match is a `sigma.<rule>` finding carrying the rule's level
(mapped to severity) and first `attack.t*` tag (mapped to technique), and it
keeps an otherwise-dropped high-volume event. A rule's other technique tags
are kept in the event-log result's `meta.sigma.techniques`, and the
[Navigator export](#attck-navigator-layers) places the rule's findings on all
of them. Rules are read with a
dependency-free YAML-subset parser, so the zero-dependency Go tree stands.

The flag takes a comma-separated spec where each entry is a `.yml`/`.yaml` file,
a directory, or **`builtin`** — a small curated starter pack embedded in the
binary and mapped to the channels lrng collects (encoded PowerShell, PsExec and
smbexec service installs, shadow-copy deletion, LSASS-dump command lines,
credential-tool keywords, a windowed failed-logon burst and password spray,
Defender real-time-protection changes, external RDP by source CIDR, and a log
clear that lands within minutes of a service install), so Sigma is useful with
nothing on disk.

```powershell
.\lrng.exe -sigma builtin -out E:\case42\HOST01.json        # the bundled pack
.\lrng.exe -sigma .\rules -out E:\case42\HOST01.json        # your own rules
.\lrng.exe -sigma builtin,.\rules -out E:\case42\HOST01.json   # both
.\lrng.exe -evtx E:\case42\winevt\Logs -sigma builtin       # offline, any OS
```

**Supported:** string matching with `*`/`?` wildcards (a wildcard spans line
breaks, as in a multi-line script block); the `|contains`,
`|startswith`, `|endswith`, `|all`, `|re` (with the `|i`, `|m` and `|s` flags),
`|cased` and `|windash` (treats every
`-`/`/` as any Windows dash variant — `-`, `/`, en/em dash, horizontal bar)
modifiers; `|base64` (match a value's base64 encoding) and `|base64offset`
(match it as it appears base64-encoded at any byte alignment), each optionally
after `|wide`/`|utf16le`, `|utf16be` or `|utf16` to encode the value as UTF-16
first — the shape of a PowerShell `-EncodedCommand`; `|cidr` (match an IP-address field against a CIDR network, IPv4
or IPv6); `|fieldref` (compare a field to another field's value — on its own, or
with `|contains`/`|startswith`/`|endswith` and `|cased`); numeric
`|lt`/`|lte`/`|gt`/`|gte`, `|exists`, and null matches; list values (OR, or AND
with `|all`); a selection that is a list of maps; keyword lists; the condition
language (`and`/`or`/`not`, parentheses, and `N`/`all`/`1 of them` or
`… of <pattern>`, where `*` may stand anywhere in the pattern); the scalar aggregations
`<expr> | count|min|max|avg|sum([field]) [by <field>] <op> <n>` — evaluated
across the whole run and emitted as a synthetic record per over-threshold group.
A `count`, `count(field)` or `sum` with `>`/`>=` and a detection `timeframe:`
is instead evaluated as a **sliding window** of that width, firing if any window
crosses the threshold (a burst of failed logons, a spray across distinct
accounts, or a volume spike — not the same count spread thinly over a week).
And the temporal
`<expr> | near <expr>` with a detection `timeframe:` window, which fires when the
named selections co-occur inside one window (an install-then-wipe sequence, say).
`logsource` narrows a rule to a channel/event when its service or category is one
lrng maps; otherwise the rule is tried against every event. A
`process_creation` rule runs on Sysmon event 1 and on Security 4688 alike: a
4688 also carries Sysmon's field names (`Image`, `ParentImage`, `ProcessId` and
`ParentProcessId` in decimal, `User` as `DOMAIN\user`, `LogonId`,
`IntegrityLevel`), so the rules SigmaHQ writes for Sysmon work on a host that
only audits process creation. Fields a 4688 doesn't record (`Hashes`,
`OriginalFileName`, `ParentCommandLine`, `CurrentDirectory`) stay absent, and a
rule that needs one doesn't match.

**Not evaluated — skipped with a reason, never mis-scored:** `|expand` and other
modifiers not listed above, `|wide`/`|utf16` without a base64 modifier (event
values are already decoded text), a `| near` with no `timeframe` (it has no defined
window), a `timeframe` on `min`/`max`/`avg` or with an operator other than
`>`/`>=` (no sound sliding-window meaning), and a condition that names a
selection the rule doesn't define. Skipped
and failed-to-parse counts are printed to stderr. The eventlog result's
`meta.sigma` lists each skipped rule with its reason (`skipped`) and each file
that failed to parse (`failed`), the way YARA compile failures are listed — a
detection tool must say which rules it could not run rather than quietly
matching nothing.

---

## Super-timeline

`-timeline` adds a synthetic `timeline` result that merges every timestamped
artifact the other collectors gathered into one oldest-first view: prefetch run
times, service / autorun / registry key-last-write times, scheduled-task cache
writes, account last-logon and password-set times, ShimCache / AmCache times,
and event `TimeCreated`. Each entry names its source collector, the artifact
timestamp it came from, an identifying detail, and a pointer back to the source
record; when that record carries a finding, the entry shows the top rule and
severity, so detections sit in sequence with the activity around them. Timeline
entries hold no findings of their own, so the report's finding counts are
unchanged. It's a post-pass (run after correlation), works for live and `-evtx`
runs, and is bounded — past the cap the most recent entries are kept and the
truncation is noted in `meta`.

---

## Indicators (IOC export)

`-iocs` adds a synthetic `iocs` result: the indicators of compromise distilled
out of the run, deduplicated and ranked, so what an analyst does *after* triage
— block these addresses at the firewall, sweep these hashes across the fleet,
search these domains in the DNS logs — is a copy-and-go list rather than a
scrape through nested records.

Scope is deliberately tight: only records that **carry a finding** (at
*notable* or above — an *info* annotation such as an upgraded library doesn't
make an artifact an indicator) contribute, so the result is the set of
indicators tied to something the tool actually flagged, not a full host
inventory. Each indicator is deduplicated across every
record it appeared in — including across collectors, so the address a
connection beaconed to and the same address sitting in the DNS cache become one
entry — and ranked by the highest severity of the detections that referenced
it, so the ones worth acting on first sort to the top.

| Type | Drawn from | Kept when |
|---|---|---|
| `ipv4` / `ipv6` | any address field (a connection's `remote_addr`, a resolved `addresses`, a logon's `IpAddress`) | the address is **public** (same `aidetect.PublicAddr` test the rest of the tool uses) and not the socket's own local side — a host never lists itself or RFC1918 space |
| `domain` | fields that hold a hostname (the DNS cache's `name`, a connection's correlated `remote_hosts`) | it has the shape of a DNS name — so a process merely *named* like a domain isn't swept up |
| `sha256` / `sha1` | any field (`image_sha256`, AmCache `sha1`, …) | the value is bare hex of the exact length |
| `filepath` | path-bearing fields (`image_path`, `program`, COM `server`, `library`, `suspicious_modules`, …) | the value has a drive-letter or UNC shape, or is an absolute POSIX path — so a registry key or a task path is never mistaken for a file. Windows paths dedupe case-insensitively, POSIX paths as written; a Linux path's ` (deleted)` marker is dropped (it's where the payload ran from) and a memfd, which is no location, is skipped |

Each record carries the indicator's `type` and `value`, the `max_severity` and
the distinct `rules` of the detections that referenced it, a `source_count`, and
`sources` back-pointers into `results[result].records[record]` naming the field
each value came from — so an analyst can see *why* an indicator is on the list
before acting on it. The pass descends into the nested `event_data`/`user_data`
maps (an `IpAddress` behind a failed-logon event is captured under its leaf
field), runs after correlation so a cross-collector finding's indicators are
included, and skips the `timeline` and its own `iocs` result so no derived view
feeds back in. It works for live and `-evtx` runs, carries no findings of its
own (so finding counts are unchanged), and is bounded (50,000 indicators,
lowest-severity dropped past the cap). `meta.by_type` counts the set by type.

```powershell
.\lrng.exe -iocs -out E:\case42\HOST01.json                 # triage + an indicator set
.\lrng.exe -evtx E:\case42\winevt\Logs -iocs -out logs.json # offline, same pass
.\lrng.exe -timeline -iocs -out E:\case42\HOST01.json       # both post-passes
```

```jsonc
// one record of the "iocs" result
{ "fields": {
    "type": "ipv4", "value": "203.0.113.7",
    "max_severity": "suspect", "source_count": 2,
    "rules": ["ai.llm_dns_cache", "network.lolbin_outbound"],
    "sources": [ { "collector": "network",  "record": 41, "field": "remote_addr" },
                 { "collector": "dnscache", "record": 6,  "field": "addresses" } ] } }
```

---

## ATT&CK Navigator layers

`-navigator <path>` writes, beside the report, a layer for MITRE's
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): every
technique the run's findings name, shaded by the worst severity that hit it.
Open it with *Open Existing Layer → Upload from local*, in the hosted
Navigator or a copy you host yourself for an air-gapped case. The layer is
Navigator layer format 4.5 for Enterprise ATT&CK, and gets a `.sha256` like the
report.

```sh
lrng -out HOST01.json -navigator HOST01-layer.json            # a layer from this run
lrng -navigator-from HOST01.json -navigator HOST01-layer.json # offline, from a saved report (any OS)
lrng -navigator-from HOST01.json -navigator-min suspect       # just suspect and critical, to stdout
lrng -navigator-from HOST01.json -expect scattered-spider.md -expect-min 60 -navigator coverage.json
```

**The findings layer.** A technique's score is the highest severity among its
findings (1 *notable*, 2 *suspect*, 3 *critical*, or 0 *info* with
`-navigator-min info`), on a pale yellow to dark red gradient. Its comment
lists the rules behind it, most severe first (`cred.ntds_copy (×2, worst
critical)`), and its metadata gives the number of findings, the highest
severity and confidence, and the collectors. The layer's own metadata names
the host, run ID, collection time, lrng version, the ATT&CK version the
findings were mapped with, the report's SHA-256 (when the report went to a
file), and what was left out.
*Info* findings are left out unless `-navigator-min info` is given; findings
that name no technique are counted, not shown.

**Retired technique IDs.** ATT&CK v19 split Defense Evasion into Stealth and
Defense Impairment and revoked T1562 (Impair Defenses) and several
sub-techniques in favour of new IDs, which the Navigator no longer shows under
the old ones. lrng's rules use the current IDs, and the export maps any
retired ID it meets (an older report, a Sigma rule's tags, a third-party
dataset such as LOLDrivers) through ATT&CK's own revocations to the technique
that replaced it: T1562.001 lands on T1685, commented *Mapped from T1562.001,
revoked in ATT&CK*. A deprecated technique with no successor is shown and
marked deprecated; an ID ATT&CK doesn't know is left out and listed in the
layer's metadata.

**Coverage against an expected set.** With `-expect`, the layer compares the
findings to the techniques an emulation, a purple-team plan or a threat
profile says should appear. The expected file is either a Navigator layer
(every technique in it counts; one with `"enabled": false` is out of scope) or
any text or Markdown file: every `T####` or `T####.###` in it counts, so a
threat-intelligence profile works as it is. IDs on a line that starts *Out of
scope:* or *Not observable:* (after any list marker or emphasis) are marked
out of scope: behaviour a host can't show, such as a phone call to the help
desk.

| State | Colour | Meaning |
|---|---|---|
| Detected | blue | a finding names the technique, or one of its sub-techniques when the parent is expected |
| Partial | light orange | a sub-technique was expected and only its parent fired |
| Missed | orange | expected, nothing fired |
| Extra | gray | fired, not expected |
| Out of scope | not shaded (disabled) | marked out of scope in the expected file; not counted either way |

The detection rate is detected over expected techniques in scope; partial
matches are shown but not counted. The console prints a summary line
(`expected 40, detected 12 (30%), partial 2, missed 26, extra 5, 3 out of
scope`), and `-expect-min <percent>` exits with status 3 when the rate is
below it, the same status as `-fail-on`, so a purple-team pipeline can fail
a run that misses too much. Expected IDs are mapped through the same
revocations as the findings, so a profile written against an older ATT&CK
release still lines up.

**What a layer carries.** Technique IDs, rule names, counts, severities,
confidences and collector names, plus the host name and run ID in its
metadata. It never includes a finding's detail text or any record field, so
no command line, path, user name or address from the host. Treat the host
name as you would the report's when sharing a layer outside the case.

`-navigator-from` reads one JSON report (schema 1.2, up to 256 MiB, not JSONL
or HTML) and collects nothing. With no `-navigator` path it writes the layer
to stdout. It accepts only `-navigator`, `-navigator-min`, `-expect`,
`-expect-min`, `-force` and `-quiet`, and refuses a layer path that would
replace the report or its checksum.

### The ATT&CK dataset

The export maps IDs with a table of Enterprise ATT&CK's tactics and
techniques, active, revoked and deprecated
(`internal/attack/data/enterprise.tsv`, now ATT&CK v20.1), generated by
`cmd/attackgen` from MITRE's STIX bundle and embedded in the binary. The same
run rewrites the report viewer's tactic strip, so the two never disagree.
Refresh it after an ATT&CK release:

```sh
curl -LO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
make attack-data       # attackgen -in enterprise-attack.json -out internal/attack/data/enterprise.tsv -viewer viewer/lrng-viewer.html
```

`go test ./internal/attack` then fails if any built-in rule, Sigma rule in the
bundled pack or sidecar check names a technique the new release revoked or
deprecated, so a retired ID can't ship. ATT&CK is © The MITRE Corporation,
reproduced and distributed with its permission (see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

---

## Watch mode (beaconing)

A snapshot shows what is connected at one instant; a beacon that sleeps
between check-ins is usually not. `-watch <duration>` first records the host
for that long — which process connects where and when, its DNS lookups, the
processes that start — then runs the normal snapshot, and scores the window
for check-ins too regular to be a person. Whatever watch mode flags is
enriched by the same run's hashes, signatures, memory scan and intel.

```powershell
.\lrng.exe -watch 15m -out E:\case42\HOST01.json        # watch, then the snapshot
.\lrng.exe -watch 15m -watch-only -watch-raw E:\case42\HOST01-events.jsonl -out E:\case42\HOST01-watch.json
```

```sh
sudo ./lrng -watch 15m -out /mnt/case42/web01.json      # Linux, as root
lrng -watch-from HOST01-events.jsonl -out rescored.json  # offline: rescore a saved stream (any OS)
```

`15m` is a good starting point: seven check-ins from a 2-minute beacon. The
window is passive: lrng does nothing else while it records, so its own work
never shows up as traffic, and its own process is filtered out at the source.

**Sources (Windows, elevated).** A real-time ETW session,
`lrng-watch-<run_id>`, with three providers: Microsoft-Windows-Kernel-Process
(process starts and stops), Microsoft-Windows-Kernel-Network (TCP connects,
accepts, sends and receives, UDP datagrams, IPv4 and IPv6, with the owning
PID) and Microsoft-Windows-DNS-Client (event 3008: each completed lookup with
its answers, which name the addresses flows go to). Event fields are decoded
from the schema TDH reports for each event version, not fixed offsets. ETW
events carry no payload: watch mode records addresses, ports, sizes and names,
never content. The session is stopped on exit, Ctrl+C and timeout, and
sessions left by a crashed run are stopped before a new one starts (Windows
allows 64).

**Sources (Linux, root).** Three kernel interfaces, and nothing loaded into
the kernel but a socket filter. The process connector (netlink) reports every
exec, fork and exit. A packet socket with a classic BPF filter keeps the
headers of outbound TCP SYNs (a connection starting) and outbound UDP
datagrams, and the first 4 KB of DNS queries and answers; everything else
stays in the kernel, and no payload beyond DNS is kept. sock_diag names the
socket behind each packet's addresses, and `/proc/<pid>/fd` says which process
holds it: processes started in the last minute and recent socket owners
first, then a scan of every process, which starts as soon as one is needed
and is paced by a budget that keeps scanning within about 5% of a core.
Each lookup is paired with its answer. A lookup a local resolver
(systemd-resolved, dnsmasq) forwards upstream counts once, for the program
that asked. A lookup whose socket closed before its
owner was found is credited to the program that next connects to one of its
answers. A curl loop, a new process for every check-in, is attributed and
scored as one program, which the Linux CI job checks on every run.

**What a flow is.** One program (image path plus the snapshot's SHA-256, so a
restarted program merges) talking to one destination: the registrable domain
when a lookup in the window answered for the address, otherwise the address
and port. Connection starts less than a second apart are one check-in; for
UDP, a datagram after two seconds of quiet starts a new one. Loopback,
link-local and multicast destinations are ignored.

**The score.** For a flow with at least 6 check-ins (`-watch-min-events`)
spanning at least three of its intervals, from the intervals' median *m*,
quartiles *Q1* and *Q3*, and median absolute deviation *MAD*:

| Part | Formula | Weight |
|---|---|---|
| Skew | 1 − \|(Q1 + Q3 − 2m) / (Q3 − Q1)\| | 0.35 |
| Dispersion | max(0, 1 − (MAD / m) / 0.5) | 0.35 |
| Coverage | min(1, n·m / window) | 0.20 |
| Size | max(0, 1 − MAD(bytes) / median(bytes)) | 0.10 |

Without byte counts for most check-ins the first three weights are scaled to
sum to 1. Skew is RITA's Bowley measure: uniform jitter is symmetric, so it
stays near 1 under heavy jitter while dispersion falls (about 0.8 at ±20%,
0.5 at ±50%). As in RITA, skew counts as perfect when the median equals a
quartile, and lrng also treats it so when the quartiles are within a tenth of
the median of each other, where a second either way is noise. The weights
were checked by simulation (300 trials per pattern, 15-minute window, no
sizes; `internal/watch/score_test.go` keeps it as a test):

| Traffic | Median score | Scored 0.65+ |
|---|---|---|
| 60 s beacon, ±20% jitter | 0.84 | 98% |
| 60 s beacon, ±50% jitter | 0.73 | 83% |
| Random arrivals (Poisson, 60 s mean) | 0.45 | 2% |
| Lognormal gaps (agent-like, 60 s median) | 0.42 | 5% |
| Bursty human use | — | 1% |

**HTTP/3 (QUIC).** QUIC check-ins have no connection either source can see, so for
UDP a burst of datagrams after two seconds of quiet is one check-in, and an
HTTP/3 beacon is scored like an HTTPS one. UDP 443 is labeled `quic`
(T1071.001). HTTP/3 can run on any port, so a UDP flow on another port is
labeled `quic` too when the program learned that port the ways HTTP/3 is
advertised: it also spoke HTTPS (TCP 443) to the same address, where an
`Alt-Svc` header names the port, or it looked up the host's HTTPS or SVCB
record (RFC 9460). The record's `quic_evidence` says which. Otherwise it stays
plain `udp` (T1071): it is still scored, but neither source keeps the
payload, so a QUIC packet isn't recognized by its header. The snapshot's
`network.quic_outbound` (UDP 443 from a program that isn't a browser) raises
a QUIC beacon's severity.

Each scored flow is a record of the `watch` result with its score and parts,
check-ins, interval statistics, destination, addresses and byte counts, so a
finding's score can be checked by hand.

| Rule | Technique | Fires when |
|---|---|---|
| `network.beacon` | T1071.001 (web, QUIC), T1071.004 (DNS), else T1071 | a flow scores 0.65 or more |
| `network.beacon_rotating` | T1008 | a program's check-ins across two or more destinations or transports score 0.65 or more combined, though no single flow does |
| `dns.periodic_query` | T1071.004 | a program's lookups of one domain score 0.65 or more (not reported again when they belong to a beacon already found) |
| `dns.tunnel_rate` | T1071.004 | 30 or more unique names a minute under one domain, with mean label entropy of 3.5 bits or more, or mostly TXT or NULL queries |
| `process.periodic_spawn` | T1053 | the same command line starts 4 or more times at regular intervals |

**Severity.** A score of 0.80 or more is *suspect*, and 0.65 to 0.80 is
*notable*. One corroborating signal raises it one step (0.80 and up with one
is *critical*): an unsigned or untrusted image, an image in an unusual folder,
a memory finding on the same process (`memory.stack_unbacked`, a decoded
beacon configuration), a QUIC, DoH or direct-DNS finding on it, or with
`-intel` a destination classified as hosting, Tor or an anonymizer. A reused
PID running something else doesn't lend its findings.

**Expected noise.** Windows Update, Defender, telemetry, time sync, browsers
and their updaters, OneDrive, Teams, Office and Slack check in by design, as
do Linux's resolvers, time and DHCP clients, snapd, PackageKit and fwupd. A
built-in list, each entry pinned to the folder that program installs to (a
same-named copy elsewhere isn't excused), keeps them from becoming findings;
`-allow-beacon name.exe,...` adds programs on any path (on Linux, by file name: `-allow-beacon backup-agent`). A snapshot that finds
the image unsigned or untrusted, or a memory finding on it, overrides the
list. Excused flows are still recorded, with the reason.

**Safety limits.** Each flow keeps its last 512 check-ins; at most 20,000
flows and 2 million check-ins, lookups and process starts are held, and past
that the least active flows are dropped and counted in the result's
`meta.dropped`. ETW's own losses go in `meta.etw_events_lost`; on Linux, the
kernel's go in `meta.packets_dropped_by_kernel` and `meta.proc_events_lost`.
Event callbacks only parse and append; scoring runs once the window closes.
The result's meta records the recording's CPU time and heap, which both CI
jobs report on every run (about 0.1% of a core idle on either system).

**Saved streams.** `-watch-raw` writes the normalized events as they are
recorded, as JSON Lines (a header, one line per event, and an end line when
the window closed cleanly), with a `.sha256`. `-watch-from` rescores one on
any OS, through the same code as a live run, with its own `-watch-min-events`
and `-allow-beacon`, and records the stream's SHA-256 in the result. It
accepts only output, Navigator, `-iocs`, `-intel`, `-timeline` and `-graph`
flags beside its own.

**Known blind spots.**

- A flow is scored only with 6 check-ins (`-watch-min-events`) spanning at
  least three of its intervals, so a 1-hour beacon needs a watch of about 6
  hours.
- Jitter above about 50% weakens dispersion, and timing that isn't uniform
  defeats both interval measures. AI agent (MCP) traffic, with lognormal gaps,
  scores low, so periodic scoring won't misfire on agents, but it won't catch
  malware that mimics agent timing either; that stays with the AI modules.
- A reused connection (HTTP keep-alive, a websocket) is one check-in. Timing
  sends within a connection is a later version's work.
- On Linux, a socket that closes before lrng finds its owner (within a
  millisecond or two, quicker than a network round trip) is recorded with
  PID 0 and reported as an unattributed process; `meta.unattributed_events`
  and `meta.unattributed_because` count them. Unattributed traffic is still
  scored per destination, but not checked for rotation, since it mixes
  programs. Containers in their own network namespace are seen after NAT, so
  their traffic is unattributed too.
- On Linux, TCP flows have no byte counts (the filter keeps only SYNs), so
  they score without the size part, and IPv6 packets with extension headers
  are skipped.
- Run Linux watch mode on the host, not in a container: the process
  connector speaks only in the host's network namespace and reports the
  host's PIDs.

---

## Endpoint intelligence (offline)

`-intel` adds a synthetic `intel` result that puts a name to the addresses the
run observed. The collectors tell you a host talked to `185.220.101.47`; this
pass tells you *what that is* — the AS and organisation that own it, the country
it's allocated in, and whether it's a cloud platform, a CDN, a hosting/VPS
provider, a public DNS resolver, Tor, or an anonymising VPN/proxy.

It is **wholly offline**: a dataset compiled ahead of time and bundled into the
binary, looked up by an in-memory longest-prefix match — no WHOIS, no geo-API, no
DNS. That is the point. By the time a responder reaches a box it is often
network-contained or air-gapped, and reaching out to a reputation service would
also tip off an attacker watching the wire. So the lookups are done once, in
advance, and the host does none at run time.

| Category | Means |
|---|---|
| `cloud` | IaaS / general cloud compute (AWS, Azure, GCP, Oracle, …) |
| `cdn` | content-delivery / edge (Cloudflare, Fastly, Akamai, …) |
| `hosting` | hosting / VPS / dedicated-server providers (OVH, Hetzner, DigitalOcean, …) — where throwaway C2 often lives |
| `dns` | public recursive DNS resolvers (Quad9, OpenDNS, Google/Cloudflare DNS) |
| `tor` | Tor network infrastructure (exit, relay, directory authority) |
| `anonymizer` | commercial VPN / open-proxy / anonymising egress |

**Scope** is every public remote address across the real collector records — not
only detection-linked ones, because attribution is useful context on all of a
host's external contacts. The socket's own local side and private/reserved space
are excluded (same `aidetect.PublicAddr` test the rest of the tool uses), and
addresses are deduplicated across the run. Each record carries the matched
`prefix`, the `asn`, `org`, `country` and `categories` when the dataset knows
them, `source_count` and `sources` back-pointers into
`results[result].records[record]`, and — when a finding sat on a record the
address appeared in — that record's `co_max_severity` and `co_rules`, so an
address that is both externally flagged *and*, say, a Tor node sorts to the top.
A miss is reported as `"attributed": false`, never guessed.

**Findings.** Two categories are high-signal enough to flag on their own: a
contact with Tor infrastructure raises `intel.tor_endpoint` (T1090.003,
*suspect*) and a contact with a known anonymising VPN/proxy raises
`intel.anonymizer_endpoint` (T1090.002, *notable*) — both classic anonymised-C2
and exfiltration channels. `cloud` / `cdn` / `hosting` / `dns` are context on the
record only; flagging them would drown the report. The bundled dataset carries
Tor but **no anonymizer entries** (commercial VPN egress mostly sits in ordinary
hosting ASNs, so it can't be tagged by ASN without flagging the hosting
provider); to use the category, map the ASNs you trust with `intelgen -cats`, or
supply your own dataset with `-intel-db`.

**It enriches the IOC set.** With `-iocs` as well, each IP indicator in the
`iocs` result gains `intel_asn` / `intel_org` / `intel_country` /
`intel_categories` in place — so an exported blocklist ships with its "who /
where / what" attached.

**Freshness is explicit.** Attribution is only ever as current as the dataset,
so the result's `meta.dataset` records the dataset's source, generation date and
entry count, and the report's `run.intel_dataset` repeats it — a stale lookup is
visible as such.

```powershell
.\lrng.exe -intel -out E:\case42\HOST01.json                  # attribute the host's external contacts
.\lrng.exe -intel -iocs -out E:\case42\HOST01.json            # + an attributed blocklist
.\lrng.exe -intel-db .\endpoints.tsv -iocs -out HOST01.json   # use a refreshed dataset (implies -intel)
.\lrng.exe -evtx E:\case42\winevt\Logs -intel -out logs.json  # offline, same pass
```

```jsonc
// one record of the "intel" result — a flagged connection to a Tor node
{ "fields": {
    "address": "128.31.0.39", "version": "ipv4", "attributed": true,
    "prefix": "128.31.0.39/32", "asn": 3, "country": "US",
    "org": "Tor directory authority (moria1)", "categories": ["tor"],
    "co_max_severity": "suspect", "co_rules": ["network.lolbin_outbound"],
    "source_count": 1,
    "sources": [ { "collector": "network", "record": 0, "field": "remote_addr" } ] },
  "findings": [ { "rule": "intel.tor_endpoint", "severity": "suspect",
    "technique": "T1090.003", "confidence": 75,
    "detail": "remote address 128.31.0.39 is Tor network infrastructure …" } ] }
```

### The dataset, and refreshing it

The binary ships a real, generated dataset (`internal/intel/data/endpoints.tsv`,
~25k prefixes) built by `cmd/intelgen` from current, public sources: per-ASN CIDR
allocations for the major cloud / CDN / hosting / DNS providers, the live Tor
exit list, and a small built-in overlay of public resolvers and the Tor directory
authorities. Regenerate it on a networked workstation (never on the triaged
host), then rebuild `lrng` to embed the result.

**From GitHub-hosted feeds** (works behind a restrictive egress allowlist — only
`raw.githubusercontent.com` is needed):

```sh
# per-ASN CIDRs from ipverse/asn-ip, for the ASNs intelgen categorises
mkdir asndir
for asn in 16509 8075 15169 13335 54113 20940 14061 16276 24940 63949 20473 31898 19281 36692; do
  for fam in ipv4 ipv6; do
    curl -fsS "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/$asn/$fam-aggregated.txt" \
      -o "asndir/$asn-$fam.txt" || true
  done
done
# the TorProject exit list, mirrored by firehol
curl -fsS "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/tor_exits.ipset" -o tor_exits.lst

go run ./cmd/intelgen -asn-cidrs asndir -tor tor_exits.lst \
  -out internal/intel/data/endpoints.tsv
```

**From iptoasn.com** (adds a country to every prefix, and full ASN coverage;
larger, and needs direct access to iptoasn.com):

```sh
curl -LO https://iptoasn.com/data/ip2asn-combined.tsv.gz
curl -L  https://check.torproject.org/torbulkexitlist -o torbulkexitlist
make intel-data        # intelgen -ip2asn … -tor …  (add -countries for per-prefix country)
```

`intelgen` tags ASNs by a built-in, overridable map (`-cats`), marks the Tor list
as `tor`, and overlays the known public resolvers (so `8.8.8.8` reads as `dns`,
not just its host ASN's category) and Tor directory authorities. The dataset
format is plain tab-separated text — `CIDR  ASN  CC  CATEGORIES  ORG` — so it
diffs cleanly and can be hand-edited. Point `-intel-db` at a file to use one
without rebuilding.

### The vulnerable-driver dataset

The `drivers` collector's list (`internal/vulndrivers/data/loldrivers.tsv`) is
generated by `cmd/drivergen` from LOLDrivers' published API file and embedded
in the binary. It keeps each driver's id, category, ATT&CK technique, CVEs and
file names, and each sample's file and Authenticode SHA-256 and SHA-1, sorted
so a refresh diffs cleanly. Refresh it before a release:

```sh
curl -LO https://www.loldrivers.io/api/drivers.json
make driver-data       # drivergen -in drivers.json -out internal/vulndrivers/data/loldrivers.tsv
```

LOLDrivers is licensed under the Apache License 2.0; its license is shipped
beside the data and in every release archive (see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

---

## Demo

`demo/linux-detection-demo.sh` stages benign stand-ins for six common Linux
attacker TTPs — a payload run from `/tmp`, a process masquerading as a kernel
thread, cron and systemd persistence, a fetch-and-run cradle and a reverse-shell
one-liner — then runs a triage, prints what fired, and leaves the report as
`lrng-demo-report.html`, in the report viewer. Every "payload" is `sleep`,
the only addresses are the documentation range, and everything it stages is
removed on exit.
It's a one-command way to see the Linux detections work (and a good screen
recording). See [`demo/README.md`](demo/README.md).

```sh
make build && sudo ./demo/linux-detection-demo.sh
```

---

## Platform support

| | Supported |
|---|---|
| **OS** | Windows 10 / Windows Server 2016 or later; Linux (kernel with `/proc` — the release binaries are fully static, so any distro, glibc or musl) |
| **Arch** | x64, ARM64 (Windows and Linux), x86 (32-bit Windows only — see below) |
| **Privileges** | Run elevated (Windows) or as root (Linux). The report records whether it was (`run.elevated`); without it, other users' processes, their open sockets, `/proc/<pid>/exe` targets and `/etc/shadow` are unreadable and those details are incomplete. |

### Collectors by OS

The collection framework is portable; each collector is implemented per OS. The
set that compiles and runs is exactly the set `-list` shows on that host.

| Collector | Windows | Linux | Linux source |
|---|---|---|---|
| `processes` | ✅ | ✅ | `/proc/<pid>/{status,stat,exe,cmdline}`, `/etc/passwd` |
| `network` (TCP) | ✅ | ✅ | `/proc/net/tcp{,6}` + `/proc/<pid>/fd` for the owning PID |
| `udp` | ✅ | ✅ | `/proc/net/udp{,6}` |
| `modules` | ✅ | ✅ | `/proc/<pid>/maps` (executable, file-backed mappings) |
| `localaccounts` | ✅ | ✅ | `/etc/passwd`, `/etc/group`, `/etc/shadow`, and each user's `authorized_keys` (via sshd's `AuthorizedKeysFile`) |
| `autoruns` (persistence) | ✅ | ✅ | ld.so.preload, cron, anacron and queued `at` jobs, systemd (every `Exec*` command: start, stop, reload, condition), rc.local, XDG autostart, shell profiles, `/etc/pam.d` and PAM modules (with dpkg's md5sums), `/etc/sudoers{,.d}`, `/etc/udev/rules.d` |
| `aiagents` | ✅ | ✅ | AI clients' MCP and settings files under each home (`/etc/passwd` homes), and a bounded sweep of the homes for agent instruction files |
| `runhistory`, `wfp` | ✅ | — | Loaded users' RunMRU entries and read-only native WFP app-specific BLOCK-filter enumeration |
| `-cloud-audit`, `-cloud-only` | ✅ | ✅ | Offline model-service audit metadata analysis; native AWS/GCP/Azure formats and normalized JSONL |
| `rootkit` | — | ✅ | `/proc` listing vs. `/proc/<pid>` probes; `sock_diag` netlink vs. `/proc/net/{tcp,udp}{,6}` |
| AI module A (LLM callouts) | ✅ | ✅ | runs on the Linux `network` collector (OS-agnostic) |
| `memory` (opt-in) | ✅ | ✅ | the Rust sidecar reads `/proc/<pid>/{maps,mem,map_files}` |
| `kmod`, `ebpf`, `journald` | — | ✅ | `/proc/modules`, `/sys/module`, `modules-load.d`, `modprobe.d`; `bpf(2)` and `/proc/kallsyms`; the journal files under `/var/log/journal` and `/run/log/journal` |
| `eventlog`, `sigma`, `-timeline`, `-iocs`, `-intel` | ✅ | ✅ | portable — on Linux the event log is Windows `.evtx` triaged offline with `-evtx` (there is no live Windows log to read) |
| `amcache`, `authenticode`, `comhijack`, `prefetch`, `shimcache`, `wmi`, `dnscache`, `services`, `scheduledtasks` | ✅ | — | Windows-specific concepts; on Linux, service and scheduled-task persistence is covered by `autoruns` (systemd and cron) |
| `drivers` (BYOVD) | ✅ | — | Windows drivers; Linux kernel modules are `kmod`'s. Sysmon driver-load events are matched in offline `-evtx` triage on any OS |
| `lateral`, `defenses`, `kerberos` | ✅ | — | Windows named pipes, Impacket's output files, port proxies, Defender, AMSI and credential settings, Kerberos ticket caches. The matching event-log rules (Sysmon pipe, network, DNS, thread and registry events, Defender and Code Integrity events, pass-the-hash logons, a domain controller's and a CA's events) run in offline `-evtx` triage on any OS |
| `implants` | ✅ | ✅ | Windows: running programs outside Windows and Program Files, and NIK C2's folders and staged files. Linux: running images outside the system's program folders (through `/proc/<pid>/exe`) and executables directly in `/tmp`, `/var/tmp` and `/dev/shm` |

On Linux the heuristics are Linux-shaped: path risk grades `/tmp`, `/dev/shm`,
`memfd`, deleted images and home hidden dirs (but not the folders toolchains
and editors install into: `~/.cargo/bin`, `~/.rustup/toolchains`, nvm, pyenv,
rbenv, asdf and mise runtimes, the VS Code server and its extensions, and the
like), and the command-line analytics
catch reverse shells (`/dev/tcp`, netcat `-e`, socat EXEC, interpreter
one-liners), fetch-and-run (`curl … | sh`), base64-pipe-to-shell and persistence
writes. A process is judged by its executable as well as its name (`comm`),
which on Linux is the script's name for a `#!` script and can be set to
anything, and module A's allowlist knows the Linux executables of the browsers
and editors it allows. Executables are hashed through `/proc/<pid>/exe`, so a
deleted or memfd payload still gets a hash, and a container's process is hashed
from its own filesystem. A binary or library that was replaced on disk by a
package upgrade (the running copy shows as deleted, a new file sits at its
path) is told apart from a self-deleting payload and reported at low severity —
a patched-but-not-rebooted server doesn't light up. `lrng` targets Windows and Linux; on any other OS the collectors are
stubbed out (so the tree still builds) and simply don't appear in `-list`.

- **Older hosts.** Go 1.21+ and Rust 1.78+ binaries don't run on Windows
  7/8/8.1 or Server 2008/2012/2012 R2. For those hosts, use the PowerShell
  predecessor.
- **Use the x86 build only on 32-bit Windows.** On 64-bit Windows a 32-bit
  process runs under WOW64: file-system and registry redirection give it a
  32-bit view of `System32` and parts of `HKLM\SOFTWARE`, and it can't
  enumerate 64-bit processes' modules or fully read their memory.
- **Logged-off users.** Per-user registry autostarts are read from the hives
  that are loaded (users who are signed in or have processes running). lrng
  doesn't load other users' `NTUSER.DAT` — that would modify the live
  registry — and lists those profiles in `meta.profiles_without_loaded_hive`.
  Their Startup folders are still checked.

---

## Forensic footprint

Live response changes the system it examines. Here is what `lrng` itself
leaves behind, so you can account for it in your notes:

- **DNS.** Module A's start-up resolution sends DNS queries for the LLM
  provider hostnames and adds them to the host's DNS client cache. Use
  `-no-dns` when that cache is evidence (module A then has no IPs to match;
  the report says so), or select `dnscache`, which snapshots the cache before
  any lookup (`meta.taken_before_module_a_lookups`).
- **File reads.** Hashing opens the binaries the report names (process
  images, third-party and flagged service/autostart binaries, every driver file
  (read twice: its SHA-256 and its Authenticode digest); on Linux, process
  images through `/proc/<pid>/exe` and flagged persistence programs) — each file
  at most once per hash, up to 128 MiB. Use `-no-hash` to skip it.
- **Signature checks.** Verifying a process image opens it (to hash it for a
  catalog lookup) and queries the system catalog database. Verification is
  offline — no revocation traffic, so no network footprint — and each distinct
  image is verified once. Use `-no-sign` to skip it.
- **Endpoint intelligence** (`-intel`) adds **no** footprint: the lookup is a
  pure in-memory match against the bundled dataset, with no network I/O, no DNS
  and no file writes — it is safe on a contained or air-gapped host.
- **Memory scanning** opens other processes with `PROCESS_VM_READ` and reads
  their memory. That's exactly what EDR products watch for, so expect alerts
  (and blocks, for protected processes) and tell the SOC before a sweep. Its
  image-integrity check also reads each loaded module's file from disk. On
  Windows register capture requests `THREAD_GET_CONTEXT`, query rights and
  `THREAD_SUSPEND_RESUME`. Each capture and recheck briefly pauses one thread,
  reads its registers, and releases only that added suspension. No thread is
  held paused during memory inspection, hashing or stack walking. Target
  scheduling/timing can still be affected. Start addresses use query-only
  handles, or a handle opened with
  `THREAD_QUERY_INFORMATION` where Windows asks for that,
  and the sidecar registers a no-op vectored handler of each kind in **its own**
  process for a moment to find ntdll's handler lists; nothing is written to the
  processes it scans.
- **`lateral` and `defenses`** list the named pipes with `FindFirstFile`, which
  opens none of them, read the start of any output file Impacket left behind,
  and read Defender's, AMSI's, LSA's, the port proxies' and the environments'
  registry keys (Defender's `Exclusions` key needs administrator rights; when it
  can't be read, the record says so).
- **Process environments (Windows).** `processes` opens each process a second
  time, with `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, to read its
  environment block for the .NET runtime's variables (and keeps only those) and
  the name of the desktop it started on. LSASS is left alone. An EDR may log
  the `VM_READ` opens. The critical flag is read with the first, query-only
  handle (`IsProcessCritical`), and each image file is `stat`ed for its times.
- **`implants`** reads whole program files to search them: programs running
  from outside the Windows and Program Files folders, and programs in the
  folders NIK C2 copies itself to — up to 64 MB each and 1 GB in all — and lists
  the users' and Windows' temporary folders, reading the first kilobyte of any
  file named like NIK C2's staged files. On Linux it reads the images of
  processes outside the system's program folders through `/proc/<pid>/exe`,
  and the first four bytes of each file directly in `/tmp`, `/var/tmp` and
  `/dev/shm`, then whole files that start like an executable.
- **`kerberos`** asks LSA for ticket-cache metadata only. Run as SYSTEM it
  registers as a logon process (`LsaRegisterLogonProcess`) to read every
  session, which Windows records as event 4611 when that auditing is on.
- **`aiagents`** reads the AI clients' configuration files and sweeps home
  directories (bounded: 400,000 entries, depth 6, package caches skipped) for
  agent instruction files, opening each one it finds to read it.
- **`rootkit` (Linux)** stats `/proc/<pid>` for every PID up to the bound it
  reports and dumps the socket table twice over netlink; nothing is written.
- **Linux kernel state.** `ebpf` takes a file descriptor on each loaded eBPF
  program (and on each pinned object) just long enough to read its information;
  `kmod` and `journald` only read files — the journal is read directly, without
  journalctl, so nothing is written to it.
- **Execution artifacts.** Running `lrng.exe` and `lrng-sidecar.exe` can
  create Prefetch entries (on by default on client Windows) and process-creation
  events in whatever logging the host has.
- **Disk.** Run from external media or a read-only share where possible, and
  point `-out` off-host. `-out` refuses to overwrite an existing report or
  checksum file unless you pass `-force`. If only the checksum path already
  exists, the report is written, the earlier checksum is preserved, and the
  command reports an error; use a fresh output path or explicitly pass `-force`.
- **Integrity.** Each report is written with a `<report>.sha256` file, the
  report records the SHA-256 of the `lrng` binary that produced it and a
  `run_id`, and `make release` writes `dist/SHA256SUMS`. Record these in your
  case notes.

Everything else is read-only: registry keys are opened with `KEY_READ`,
processes with query-only rights (outside the opt-in memory scan and the
environment read above), and the DNS cache with cache-only lookups.

---

## Build

Requires Go 1.24+ (build releases with a currently supported Go release) and,
for the sidecar, Rust 1.95+ (YARA-X). `Cargo.lock` is committed and builds use
`--locked`. With YARA-X the release sidecar is about 21 MB and takes around
10 minutes to build (LTO); `cargo build --no-default-features` builds a small
sidecar without YARA (prompt scanning and memory heuristics only).

```bash
make help            # list all targets
make all             # agent + sidecar for this machine, side by side
make release         # every Windows and Linux build + dist/SHA256SUMS:
                     #   dist/windows-amd64/{lrng.exe,lrng-sidecar.exe}
                     #   dist/windows-386/{lrng.exe,lrng-sidecar.exe}
                     #   dist/windows-arm64/{lrng.exe,lrng-sidecar.exe (x64, emulated)}
                     #   dist/linux-amd64/{lrng,lrng-sidecar}        (all static)
                     #   dist/linux-arm64/{lrng,lrng-sidecar}        (all static, native aarch64)
make release-windows # just the Windows half (needs mingw-w64)
make release-linux   # just the Linux half (needs cargo-zigbuild; see below)
make check           # gofmt/rustfmt, go vet (all Windows arches), clippy
                     # (with and without YARA), Windows memory code type-check, tests
make test-race       # Go tests under the race detector
make wine-test       # optional: run the Windows test binary and a sweep under Wine
make audit           # govulncheck + cargo-audit
```

Agents are static (`CGO_ENABLED=0`), built with `-trimpath -ldflags "-s -w"`,
and stamped with the git tag and commit so every report says which build
produced it.

**CI** (`.github/workflows/ci.yml`) runs the Linux checks above, then the full
Go suite — including a sweep of every collector — on a real Windows runner,
and an integration job that builds the agent and sidecar on Windows and finds
a YARA marker in a live process's memory. On Windows the hand-written parsers
are checked against Windows itself: the Xpress Huffman decompressor against
ntdll's own codec, and the event-log parser against `wevtutil`'s rendering of
the runner's live System log. Failing tests and lints show on the pull request
as annotations, with each Go test step's skipped tests and why. A Linux release
job builds the Linux release set with the same `make` recipes `make release`
uses, fails if any artifact is dynamically linked or built for the wrong
architecture, then runs the static agent and sidecar together: a default
triage, a prompt scan, and a live memory scan that must find a YARA marker
assembled at runtime in another process's heap. Both runners' triage reports
are kept as build artifacts: a clean runner is a useful false-positive
baseline.

**Releases** are built by `.github/workflows/release.yml` when a GitHub release
is published. It runs `make release` on a Linux runner, from scratch (no build
cache), checks every binary's architecture and that the Linux ones are static,
and runs the Windows x64 and x86 agents with their sidecars on a Windows runner.
Only then does it attach an archive per platform, `SHA256SUMS` (the binaries,
as `make release` writes it) and `SHA256SUMS.archives`. It refuses a release
whose tag isn't `v` plus the version in `cmd/lrng/main.go` and
`sidecar-rs/Cargo.toml`. To verify a download, extract the archives side by
side and run `sha256sum -c SHA256SUMS`. Actions > release > Run workflow builds
and checks the same set without publishing it.

To check the prefetch decoder against real files from any OS, copy some `.pf`
files from a Windows 10 or later host and run:

```bash
LRNG_PREFETCH_SAMPLES=/path/to/pf-folder go test ./internal/collector -run PrefetchSamples -v
```

**Linux release sidecars** are fully static musl binaries, so one build runs on
any distro — glibc of any age, or musl (Alpine) — for the same reason the
Windows sidecar links its C runtime statically. wasmtime (under YARA-X)
compiles a small C helper on Unix targets, so the build needs a C compiler for
each target; [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)
supplies zig as the C compiler and linker for both, from any build host, with
no musl-tools or aarch64 cross toolchain. One-time setup:

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo install --locked cargo-zigbuild
pip install ziglang                       # or put a zig release on PATH
make release-linux
```

The ARM64 build gets a native aarch64 sidecar: unlike Windows on ARM, Linux
won't run the x64 one under emulation. Memory scanning on Linux reads
`/proc/<pid>/mem`, so run it as root (or with `CAP_SYS_PTRACE`); with Yama's
default `ptrace_scope=1` an unprivileged user can't read another process's memory.

**Cross-compiling the sidecar for Windows** uses the `*-pc-windows-gnu`
targets, which need mingw-w64:

```bash
rustup target add x86_64-pc-windows-gnu i686-pc-windows-gnu
sudo apt install gcc-mingw-w64
make sidecar-windows sidecar-windows-x86
```

The x86 sidecar is built with `--features yara-pulley`: wasmtime's JIT has no
32-bit x86 backend, so YARA conditions run on its portable interpreter there
(same results, slower). `make check-windows-rs` type-checks and lints the
sidecar's Windows memory code from a non-Windows host.

To build the MSVC target instead, use
[cargo-xwin](https://github.com/rust-cross/cargo-xwin) or build on Windows. The
repo-root `.cargo/config.toml` links the C runtime statically for MSVC builds,
so the sidecar runs on hosts without the VC++ redistributable.

---

## Usage

Run from an elevated prompt. Keep `lrng-sidecar.exe` in the same folder as
`lrng.exe` (or pass `-sidecar <path>`; a bare name is never looked up on
`PATH`).

```powershell
.\lrng.exe -list                                  # collectors available here
.\lrng.exe -version
.\lrng.exe                                        # default collectors, JSON to stdout
.\lrng.exe -out E:\case42\HOST01.json             # + E:\case42\HOST01.json.sha256
.\lrng.exe -collectors default,dnscache -out E:\case42\HOST01.json   # + DNS cache & correlation
.\lrng.exe -no-dns -out E:\case42\HOST01.json     # don't touch the DNS cache
.\lrng.exe -format jsonl -out E:\case42\HOST01.jsonl   # one event per line, for a SIEM
.\lrng.exe -timeline -iocs -format html -out E:\case42\HOST01.html   # the report in the viewer, one file
.\lrng.exe -collectors network -allow myaiapp.exe,tools.exe
.\lrng.exe -collectors services,autoruns,scheduledtasks    # just persistence
.\lrng.exe -collectors drivers,eventlog -out E:\case42\HOST01-byovd.json   # vulnerable drivers: loaded, installed, and Sysmon's load history
.\lrng.exe -collectors eventlog -out E:\case42\HOST01-logs.json   # just the event-log triage
.\lrng.exe -evtx E:\case42\winevt\Logs -out E:\case42\HOST01-logs.json   # offline: a saved log dir (any OS)
lrng -evtx Security.evtx -fail-on critical       # offline triage of one exported log
.\lrng.exe -sigma .\rules -out E:\case42\HOST01.json       # + Sigma rules over the event log
.\lrng.exe -evtx E:\case42\winevt\Logs -sigma .\rules -timeline -out E:\case42\HOST01.json   # offline + Sigma + timeline
.\lrng.exe -timeline -out E:\case42\HOST01.json            # + a unified super-timeline
.\lrng.exe -iocs -out E:\case42\HOST01.json                # + a deduplicated indicator (IOC) set
.\lrng.exe -out E:\case42\HOST01.json -navigator E:\case42\HOST01-layer.json   # + an ATT&CK Navigator layer
lrng -navigator-from HOST01.json -expect profile.md -expect-min 60 -navigator coverage.json   # offline coverage map
.\lrng.exe -watch 15m -out E:\case42\HOST01.json            # record 15 minutes for beacons, then the snapshot
.\lrng.exe -fail-on suspect -quiet -out \\share\sweep\%COMPUTERNAME%.json   # exit 3 on findings
.\lrng.exe -ping-sidecar
.\lrng.exe -prompt-scan C:\Users\x\Downloads\suspicious.bin
.\lrng.exe -yara .\rules -out E:\case42\HOST01.json        # adds the memory collector
.\lrng.exe -mem-scan 4242 -yara .\rules
```

| Flag | Default | Meaning |
|---|---|---|
| `-collectors` | `default` | comma-separated collectors; `default` is the default set |
| `-out` | stdout | report path; also writes `<path>.sha256` |
| `-format` | `json` | `json` (one envelope), `jsonl` (one event per line) or `html` (the [report viewer](#report-viewer) with the report inside) |
| `-force` | off | let `-out` overwrite an existing report or checksum file |
| `-quiet` | off | don't print the findings summary to stderr |
| `-fail-on` | — | exit with status 3 if any finding is at or above this severity |
| `-no-dns` | off | skip module A's provider lookups |
| `-no-hash` | off | don't SHA-256 the binaries the report names |
| `-no-sign` | off | don't verify the Authenticode signatures of process images |
| `-allow` | — | extra LLM-caller process names (paths are reduced to names) |
| `-timeout` | 60s | per-collector budget |
| `-workers` | 6 | collectors run concurrently |
| `-pretty` | on | indent JSON (`-pretty=false` for one line per report) |
| `-sidecar` | next to `lrng` | sidecar binary path |
| `-yara` | — | YARA rules file/dir; enables the `memory` collector |
| `-evtx` | — | offline mode: triage the given `.evtx` file(s) or directory (comma-separated) and exit; works on any OS |
| `-sigma` | — | Sigma rules over the event log: a file, a directory, or `builtin` (the bundled starter pack); comma-separated, live and `-evtx` |
| `-timeline` | off | add a unified super-timeline of every timestamped artifact (a `timeline` result) |
| `-iocs` | off | add a deduplicated, ranked indicator set (IPs, domains, hashes, paths) from detection-linked records (an `iocs` result) |
| `-navigator` | — | also write an [ATT&CK Navigator layer](#attck-navigator-layers) of the findings to this path, plus `<path>.sha256` |
| `-navigator-from` | — | offline: build a layer from a saved JSON report and exit (to `-navigator`, or stdout); works on any OS |
| `-navigator-min` | `notable` | lowest severity in the layer: `info`, `notable`, `suspect` or `critical` |
| `-expect` | — | expected techniques (a Navigator layer, or a text/Markdown file of IDs): makes the layer a coverage map |
| `-expect-min` | — | with `-expect`, exit with status 3 when under this percentage of expected techniques is detected |
| `-watch` | — | first record processes, connections and DNS for this long (1m to 24h), then run the snapshot; scores [beaconing](#watch-mode-beaconing) (Windows elevated, or Linux as root) |
| `-watch-only` | off | with `-watch`, skip the snapshot |
| `-watch-raw` | — | with `-watch`, also save the recorded event stream (JSON Lines), plus `<path>.sha256` |
| `-watch-from` | — | offline: rescore a stream saved by `-watch-raw` and exit; works on any OS |
| `-watch-min-events` | 6 | check-ins a flow needs before it is scored (4 to 512) |
| `-allow-beacon` | — | extra program names whose periodic traffic is expected |
| `-mem-scan` | — | scan one PID's memory and print the hits |
| `-mem-*` | | memory-scan options (see [Memory scanning](#memory-scanning-yara)) |

`-list` marks opt-in collectors; with no `-collectors`, the default set runs,
plus `memory` when `-yara` or `-mem-pids` is given. The sidecar commands
(`-ping-sidecar`, `-prompt-scan`) work on any OS; `-mem-scan` works on Windows
and Linux. Exit status: `0` success, `1` error, `2` bad usage, `3` `-fail-on` or
`-expect-min` threshold met.
Ctrl+C — or SIGTERM, which `timeout`, systemd and `kill` send — stops collection
and still writes the report (marked `run.interrupted`); a second one aborts at
once with status `130`.

---

## Output

**`json`** (default): one envelope per run — tool, version and commit; a
`run_id`; `host_info` (OS name/version/build, edition, install and boot time,
time zone, domain/workgroup, FQDN); a `run` section (start/end, PID,
elevation, arguments, options, agent SHA-256); per-collector results with their
own `meta` and `errors`; and a `summary` with counts by severity and by rule,
the collectors with coverage gaps, and `top_findings` pointing back to their
records (`results[result].records[record]`).

**`jsonl`**: one event per line, all sharing the `run_id` — a `run` event
(envelope and summary), a `collector` event per collector, a `record` event
per record, and a `finding` event per finding — so a SIEM can alert on
findings without unpacking nested arrays.

**`html`**: the `json` envelope inside the [report viewer](#report-viewer), one
file to open in any browser or attach to a ticket. The report is the page's
data, so the `.sha256` beside it covers both.

The shape is in [`docs/architecture.md`](docs/architecture.md);
`schema_version` (now `1.2`) tracks format changes so a parser can adapt.

---

## Report viewer

The agent stays a command-line tool: it runs on machines with no desktop, over
a remote shell, and in scripted sweeps. Reading a report happens on the
analyst's own machine, in `viewer/lrng-viewer.html` (also in every release
archive): a single offline HTML page with nothing to install. Drop a `.json` or
`.jsonl` report onto it, or open the `.html` that `-format html` wrote.

Open one run at a time. A JSONL file containing multiple run headers or events
with a different `run_id` is rejected, so another host's records cannot be
shown under the current host. Sparse record indices are bounded by the input's
line count to prevent a small malformed file from allocating a huge table.

- **The run at a glance**: the host, when and how it was collected (elevated
  or not, interrupted or not, collector errors), the report's SHA-256 to check
  against the `.sha256` lrng wrote, and a strip of ATT&CK tactics in kill-chain
  order, each with its number of findings and coloured by the worst of them.
- **Findings**, most severe first, filterable by severity, collector, tactic
  and text; each opens to the record behind it.
- **Process tree**, with the processes that have findings marked, and search
  that keeps the path down to each match.
- **Timeline**: the `-timeline` result, or one built from the report's own
  timestamps, grouped by day, with each entry linked to its record.
- **Indicators** from `-iocs`, with `-intel` attribution, copyable as a list.
- **Run and errors**, and every collector's records as a sortable, searchable
  table.

Reports carry attacker-controlled text: process names, command lines, event
data. The viewer never parses any of it as markup: every value becomes a text
node, field names are looked up without a prototype (so `__proto__` is just a
key), and the only links it makes go to `attack.mitre.org` for technique IDs it
has validated. The page's content security policy allows exactly its own
script and stylesheet, by hash, and nothing else, so it can't load or send
anything; a report you open stays on your machine. Monospace marks verbatim
evidence from the host; everything else is the viewer's own words.

CI opens a deliberately hostile report (markup, script and URL payloads in
every field, prototype keys, process cycles, a chain thousands of processes
deep) embedded, as JSON and as JSONL, plus real reports from Windows and Linux
runners, walks every view in Chromium, and fails if anything executes, any
report markup becomes an element, any request leaves the page, or the console
logs an error (`viewer/browsertest`). A Go test keeps the policy's hashes in
step with the page (`go test ./viewer -update` after editing it). The loader's
run-isolation and sparse-index regressions can also be checked without a
browser: `node --test viewer/browsertest/parse_test.cjs`.

---

## Offline case workspaces

Combine existing JSON reports from multiple hosts or runs into one offline
case, search their findings and open the exact original source record. Compare
two operator-confirmed snapshots of the same machine for selected persistent
configuration changes, with missing collectors, partial reads and ambiguous
keys shown explicitly. Original host/run boundaries and source-file digests
are retained; no host collection or server is involved.

```sh
lrng -case-report HOST01.json -case-report HOST02.json -case-name IR-42 -format html -out case.html
lrng -case-report before.json -case-report after.json -compare -same-host -format html -out comparison.html
```

Cases accept schema 1.2 JSON reports (not JSONL/HTML), with 1–16 sources,
16 MiB per source and 64 MiB total. A hostname alone does not establish machine
identity; `-same-host` records the operator's attestation. A one-sided
observation does not prove installation or removal. See [case format,
comparison scope and limits](docs/cases.md) and the [core product
priorities](docs/product-roadmap.md). Harmless fixtures are in `demo/case-*.json`.

## Roadmap

What's still to come. Everything already shipped is in
[CHANGELOG.md](CHANGELOG.md), release by release.

- [ ] **Printable findings summary**, with source references and coverage gaps.
- [ ] Broader, labeled detection-validation corpus and reproducible analyst
      workflow comparisons; see [core product priorities](docs/product-roadmap.md).

---

## Lineage & license

Successor to an earlier PowerShell live-response suite — same triage
philosophy, rebuilt as a portable compiled agent with structured output and the
AI-aware modules. MIT licensed; see [`LICENSE`](LICENSE). The bundled
vulnerable-driver dataset comes from [LOLDrivers](https://www.loldrivers.io)
under the Apache License 2.0; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

Part of [Sector 0 Cyber](https://sector0cyber.com)
