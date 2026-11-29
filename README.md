# rbx-scanner

External, read-only memory scanner for Roblox. Attaches with
`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, walks the target's
memory, pattern-scans for known engine landmarks, and emits a JSON map of
RVAs — **without injecting, hooking, writing, or allocating in the target**.

## Why this exists

Hyperion encrypts the client's `.text` section on disk and lazily decrypts
pages as they execute. Fighting that statically (signature-scraping the key
table, then ChaCha20-decrypting each page) breaks whenever Hyperion's layout
shifts — and in late 2026 the old luau-load approach no longer finds the
page-info table.

Live memory has already been decrypted by Hyperion itself for whatever code
the client has actually run. Read it. No hooks, no writes, no handle
elevation beyond read — Hyperion's object-filter callbacks generally let
`PROCESS_VM_READ` through.

## Build

```powershell
.\build.bat
```

Requires VS 2022 Build Tools + Windows SDK. Artifact lands at
`build\rbx-scanner.exe`. Single binary, no runtime deps.

## Usage

Launch Roblox. Join a game. Play for ~30 seconds so Hyperion has
lazy-decrypted the hot paths. Then:

```powershell
# find the target
.\build\rbx-scanner.exe list

# show modules in-process
.\build\rbx-scanner.exe modules

# memory layout summary
.\build\rbx-scanner.exe regions

# dump the whole main module to disk as a .bin
.\build\rbx-scanner.exe dump --out dump

# scan for engine landmarks → offsets.json
.\build\rbx-scanner.exe scan --out offsets.json

# re-scan in a loop — catches pages that get decrypted later
.\build\rbx-scanner.exe watch --interval 5 --rounds 60
```

### Output: `offsets.json`

```jsonc
{
  "pid": 12345,
  "module": "RobloxPlayerBeta.exe",
  "base": "0x7ff700000000",
  "size": 150231040,
  "results": {
    "task_scheduler_step":  { "match_rva": "0x..", "resolved_rva": "0x..", "desc": "..." },
    "scriptcontext_resume": null,
    "fake_datamodel_ptr":   { "match_rva": "0x..", "resolved_rva": "0x..", "desc": "..." },
    ...
  },
  "summary": { "hits": 5, "total": 8 }
}
```

`match_rva`   — where the signature bytes matched
`resolved_rva` — what the entry really points at, after resolving a rip-relative
                 disp32 (set per signature; `null` = raw match address)

Feed the resolved RVAs into your executor module's `offsets.hpp`.

## Dump + IDA workflow

```powershell
.\build\rbx-scanner.exe dump --out dump
# open dump\RobloxPlayerBeta.exe.bin in IDA
# -> File > Load file > Binary file, type=x64, image base = <base from scan output>
# use the JSON hits as named bookmarks: name `task_scheduler_step`, named locations load fast
```

Zero bytes in the dump = pages Hyperion hasn't touched yet. Play more, re-run.
Realistic coverage after ~2 minutes of play: 60-80% of `.text`.

## Reef notes

- **Handle open fails** (`open fail: 5` / `open fail: 0`) — Hyperion's object-
  filter may strip `PROCESS_VM_READ`. This has gotten tighter over 2026.
  Mitigations if needed:
  - Open with `PROCESS_QUERY_LIMITED_INFORMATION` only, then duplicate
    rights from a handle you already hold.
  - Use `NtReadVirtualMemory` directly via syscall (bypasses user-mode
    hooks, not kernel ones).
  - Inject a tiny reader stub into a non-Roblox helper that's already open
    on the target. (Still no writes to Roblox.)
- **Zero coverage in dump** — Roblox hasn't been played long enough. Hyperion
  only decrypts pages that execute. Open the game's menus, actually run
  scripts, take some gameplay actions, then re-run.
- **Signatures miss** — `sigs.hpp` is a starting list. Patterns drift with
  Roblox updates. Watch the `[--]` lines in `scan` output and update the
  corresponding `Sig{}` in `sigs.hpp` using the dumped binary in IDA.
- **No kernel path** — if even `OpenProcess + PROCESS_VM_READ` is denied,
  Hyperion's shutting you out via kernel-mode object callbacks. Options from
  there (driver-based read, VBS-aware reads) are out of scope here.

## What this does NOT do

- Does not inject any code into Roblox.
- Does not write to Roblox's memory.
- Does not patch Hyperion.
- Does not bypass any kernel-mode protection.
- Does not touch Roblox's files on disk.

It is a passive observer. The act of reading another process's memory is a
right you have on your own machine, but the Roblox client reports telemetry
that may note unusual access patterns. Keep it on a VM / throwaway account
if you care about your main profile.
