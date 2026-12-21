# clfs-stash

CLFS (Common Log File System) based covert data staging.

## Mechanism

Data is written into a CLFS log container via the user-mode clfsw32.dll API surface. The kernel-mode clfs.sys driver performs all container disk I/O, so minifilter `IRP_MJ_WRITE` attribution points to `clfs.sys` / SYSTEM context rather than the calling process. Container content uses an opaque CLFS binary format that standard file inspection and security tools do not parse for data extraction.

**Stash path**: Creates a CLFS log file (`.blf` metadata) and an associated container data file. Payload is chunked into 512KB CLFS records via `ReserveAndAppendLog` with forced flush. The container write path enters the kernel through clfs.sys internal mechanisms, decoupling the I/O from the operator process.

**Retrieve path**: Opens the existing CLFS log, reads the `BaseLsn` from `GetLogFileInformation`, then iterates all records via `ReadLogRecord` / `ReadNextLogRecord` to reconstruct the original payload byte-for-byte.

**Clean path**: `DeleteLogFile` atomically removes both the `.blf` metadata and all container files in a single call.

## Telemetry

### ETW-TI kernel events

| Event | Status |
|-------|--------|
| All ETW-TI events | **Zero.** All operations are local (own process). No cross-process handle, no remote memory, no thread manipulation. |

### Minifilter IRPs

| IRP | Stash path | Retrieve path |
|-----|-----------|---------------|
| `IRP_MJ_CREATE` | Yes -- `.blf` and container file creation (unavoidable) | Yes -- `.blf` open (unavoidable) |
| `IRP_MJ_WRITE` | Attributed to `clfs.sys` / SYSTEM context, not calling process | None from operator process |
| `IRP_MJ_READ` | None from operator process | Attributed to `clfs.sys` / SYSTEM context |

### Kernel callbacks

None. No process creation, no thread creation, no handle to other processes.

### Handle access masks

| Handle | Access |
|--------|--------|
| Log file | `GENERIC_READ \| GENERIC_WRITE` (via `CreateLogFile`) |

### User-mode hook evasion

- `NtClose`: Dispatched via Hell's Hall SSN resolution + indirect `syscall;ret` gadget + return-address spoofing.
- CLFS APIs: Resolved from clfsw32.dll export table via DJB2 hash walk (zero string residue). Called directly (user-mode Win32 layer, not NT syscalls). clfsw32.dll loaded via stack-constructed name string.

### Detection surface

- `.blf` and container file creation (`IRP_MJ_CREATE`) is visible from the calling process context. Use paths that blend into the target environment (e.g., `%TEMP%` for standard user, `%LOCALAPPDATA%` for per-user data).
- Container write I/O is attributed to clfs.sys kernel driver. EDR correlation between the user-mode `CreateLogFile` and the kernel-mode container writes requires CLFS-aware instrumentation, which is uncommon outside CLFS vulnerability research.
- Container content is opaque binary. CLFS HMAC hardening (CVE-2023-28252 era) targets kernel pool corruption vectors in base log parsing, not legitimate user-mode API usage.
- No Sigma rules map to CLFS log creation as a data staging technique.
- `clfsw32.dll` load event is visible via module-load notifications. CLFS is a standard Windows component used by SQL Server, DFSR, and other services, so the load blends in.

## Build

```
make            # -> clfs_stash.x64.o
make verify     # check for CRT helpers, DFR symbols, sensitive strings
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
# Stash (write data into CLFS log)
inline-execute clfs_stash.x64.o 0 C:\Users\target\AppData\Local\Temp\svclog <binary_data>

# Retrieve (read data from CLFS log)
inline-execute clfs_stash.x64.o 1 C:\Users\target\AppData\Local\Temp\svclog

# Clean (remove .blf + container files)
inline-execute clfs_stash.x64.o 2 C:\Users\target\AppData\Local\Temp\svclog
```

Aggressor:

```
# Stash
$data = readb("payload.bin");
bof_pack($bid, "szb", 0, $path, $data);

# Retrieve
bof_pack($bid, "sz", 1, $path);

# Clean
bof_pack($bid, "sz", 2, $path);
```

Args:
1. `short` -- mode: 0 = stash (write), 1 = retrieve (read), 2 = clean (delete)
2. `z-string` -- log name prefix (directory + basename, no extension). Creates `<path>.blf` and `<path>_ctr`.
3. `b-binary` -- payload data (stash mode only)

Output:
- Stash: `S <bytes_written> <record_count>`
- Retrieve: raw payload via `BeaconOutput`, then `R <total_bytes> <record_count>`
- Clean: `C ok` or `C fail`

## OPSEC notes

- Zero NTDLL$/KERNEL32$ DFR symbols in the COFF. All APIs resolved via PEB walk + DJB2 hash.
- Zero plaintext API or DLL name strings in the binary. `clfsw32.dll` name constructed on the stack at runtime.
- `objcopy --strip-unneeded` applied to all build outputs.
- API table zeroed after use to prevent memory residue scanning.
- clfsw32.dll unloaded via `FreeLibrary` after operation completes.
- File creation (`IRP_MJ_CREATE`) is unavoidable. Use paths that blend into the target environment.
- Container write/read I/O is attributed to `clfs.sys` / SYSTEM context, not the operator process.
- Container content is opaque CLFS binary format, not plaintext.
- Works as standard user (non-elevated) in any directory with write access.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
