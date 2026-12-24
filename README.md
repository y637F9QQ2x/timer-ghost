# TimerGhost

Local shellcode execution via Timer2-to-IOCP ring-0 delivery.

Links a Timer2, a WaitCompletionPacket and an I/O completion port so that a
kernel timer delivers a code address to one of the calling process's own
threads. The kernel path is not new: the Windows thread pool and the Go
runtime link the same three objects, and PoolParty's TP_TIMER variant (2023)
used it for cross-process execution. This is a process-local version, read
from ntoskrnl.exe on Build 26300.

## How It Works

The chain uses three kernel behaviors, read from ntoskrnl.exe on Build 26300
(not all are undocumented: Microsoft documents the WaitCompletionPacket and
IOCP dequeue calls, but not the Timer2 calls):

### Primitive 1 - High-Resolution Timer2 (NtCreateTimer2, attribute 0x4)

`NtCreateTimer2` with the `TIMER2_ATTRIBUTE_HIGH_RESOLUTION` flag (0x4)
creates an ExTimer2 kernel object (0xA8 bytes, `DISPATCHER_HEADER` type
0x19) via `ObCreateObjectEx` + `KeInitializeTimer2`.  With the
high-resolution attribute the kernel raises the system clock rate so the
timer fires close to its due time through `KiExpireTimer2`: Microsoft
documents that such a timer can expire up to about a millisecond late but
never early, where a default-resolution timer can be off by about 15
milliseconds.

No ETW-TI event is generated for Timer2 creation or arming.

### Primitive 2 - WaitCompletionPacket Ring-0 IOCP Delivery

`NtCreateWaitCompletionPacket` creates a bridge object
(`IopWaitCompletionPacketObjectType`, 0x70 bytes) that links a Timer2
dispatcher object to an I/O Completion Port.
`NtAssociateWaitCompletionPacket` wires the three together: Timer2 (source),
IOCP (destination), and the CompletionKey (shellcode entry point stored at
WCP+0x30).

On timer expiration, the kernel delivery path is:

```
KiExpireTimer2 (DPC at DISPATCH_LEVEL)
  -> walks DISPATCHER_HEADER+8 wait block list
  -> finds WCP entry (wait block type 0x02)
  -> calls KiInsertQueueInternal(kqueue, wcp)
  -> completion is now in the IOCP's KQUEUE
```

The delivery runs entirely in ring 0, from `KiExpireTimer2` through
`KiInsertQueueInternal`, with no user-mode transition between timer fire
and IOCP enqueue.  Because the path stays in ring 0, it skips
`NtSetIoCompletion` and `IoSetIoCompletion` along with any user-mode hooks
on those functions.  The trigger mechanism produces zero ETW-TI events.

### Primitive 3 - Pagefile-Backed Section Staging

An anonymous pagefile-backed section is created with
`NtCreateSection(FileHandle=NULL)`.  Shellcode is written into a local
`PAGE_READWRITE` view, the view is unmapped, then the section is remapped
as `PAGE_EXECUTE_READ`.  No page is mapped writable and executable at the
same time, but the section is created with `PAGE_EXECUTE_READWRITE` and its
handle still permits a writable mapping, so this is not an enforced W^X
(Write XOR Execute) policy.  The RW view generates zero minifilter IRPs (no
file handle involved).

### Execution

`NtRemoveIoCompletion` blocks the current thread on the IOCP, the same call
`GetQueuedCompletionStatus` makes.  This matches a program that reads its
own completion port, such as the Go runtime, not the thread pool, whose
workers wait through a worker factory (`NtWaitForWorkViaWorkerFactory`).
When the timer fires and the kernel pushes the completion, the dequeued
`CompletionKey` is the shellcode entry point.  The call is a direct indirect
call from the BOF's own code, not a thread pool callback dispatch.

The chain does not create a thread, queue an APC, or touch a thread
context.

### Kernel Object Signature

A Timer2 + WaitCompletionPacket + IoCompletionPort linked inside one
process is routine: the Windows thread pool creates and links all three for
its timer queue, and the Go runtime links a high-resolution timer to its
own IOCP to wake its network poller.  The value that differs from these
programs is the CompletionKey at WCP+0x30, which here is the raw shellcode
address.

## Usage

### Cobalt Strike

```
inline-execute /path/to/timer_ghost.x64.o <shellcode_file> [delay_ms]
```

Argument packing (Aggressor):

```
$handle = openf("/path/to/shellcode.bin");
$sc = readb($handle, -1);
closef($handle);

$args = bof_pack($bid, "bi", $sc, 200);
beacon_inline_execute($bid, readbof("timer_ghost.x64.o"), "go", $args);
```

### COFFLoader64

```
COFFLoader64.exe go timer_ghost.x64.o <shellcode_file> [delay_ms_int]
```

### cli4bofs

```
cli4bofs exec timer_ghost.x64.o <shellcode_file> [delay_ms_int]
```

## Arguments

| Position | Type   | Required | Default | Description |
|----------|--------|----------|---------|-------------|
| 1        | binary | Yes      | N/A     | Raw x64 shellcode bytes |
| 2        | int    | No       | 100     | Delay in milliseconds before timer fires |

If no arguments are provided, the BOF prints an error and exits cleanly
(exit code 0, no crash) on both COFFLoader64 and cli4bofs.

## OPSEC Profile

### ETW-TI Kernel Events Generated

| Syscall                           | ETW-TI Event                   | Count |
|-----------------------------------|--------------------------------|-------|
| NtCreateTimer2                    | NONE                           | 0     |
| NtSetTimer2                       | NONE                           | 0     |
| NtCreateWaitCompletionPacket      | NONE                           | 0     |
| NtAssociateWaitCompletionPacket   | NONE                           | 0     |
| NtCreateIoCompletion              | NONE                           | 0     |
| NtRemoveIoCompletion              | NONE                           | 0     |
| NtCreateSection (anonymous)       | NONE                           | 0     |
| NtMapViewOfSection (RW)           | NONE                           | 0     |
| NtMapViewOfSection (RX)           | Map-view event (ID 8)          | 1     |
| NtUnmapViewOfSection              | NONE                           | 0     |
| NtClose (x4)                      | NONE                           | 0     |
| KiExpireTimer2 (DPC, ring 0)      | NONE                           | 0     |
| KiInsertQueueInternal (ring 0)    | NONE                           | 0     |
| **TOTAL**                         |                                | **1** |

The single map-view event (ID 8, keyword MAPVIEW_LOCAL) fires for every
executable view of a non-image section.  The kernel raises it only when the
section lacks the Image flag, so DLL loads skip it and it falls outside
normal module-loading telemetry.  The event carries the mapping address but
omits the section handle and module name.

### Minifilter IRPs Generated

Zero.  The section is pagefile-backed (anonymous, no file handle), so
`IRP_MJ_CREATE` and `IRP_MJ_WRITE` are never issued.

### Kernel Callbacks Triggered

| Callback                              | Triggered | Notes |
|---------------------------------------|-----------|-------|
| PsSetCreateProcessNotifyRoutine(Ex)   | No        | No process creation |
| PsSetCreateThreadNotifyRoutine(Ex)    | No        | No thread creation |
| PsSetLoadImageNotifyRoutine(Ex)       | No        | No image loading |
| ObRegisterCallbacks (Process)         | No        | No cross-process handle operations |
| ObRegisterCallbacks (Thread)          | No        | No thread handle operations |
| CmRegisterCallbackEx                  | No        | No registry operations |

No kernel callback registered by EDR drivers is triggered by this chain.

### Handle Access Masks Used

| Handle        | Access Mask                | Notes |
|---------------|----------------------------|-------|
| Timer2        | 0x001F0003 (TIMER_ALL_ACCESS) | Own-process handle, not cross-process |
| IoCompletion  | 0x001F0003 (IO_COMPLETION_ALL_ACCESS) | Own-process handle |
| WaitCompletionPacket | 0x02000000 (MAXIMUM_ALLOWED) | Own-process handle |
| Section       | SECTION_MAP_WRITE \| SECTION_MAP_READ \| SECTION_MAP_EXECUTE | Own-process, anonymous section |

All handles are to objects created by this BOF within the current process.
No foreign process handles are opened.  `ObRegisterCallbacks` monitors
cross-process handle creation, which does not occur here.

### User-Mode Hook Evasion

| Measure | Detail |
|---------|--------|
| Indirect syscalls | All NT API calls use Hell's Hall SSN resolution with indirect `syscall; ret` gadget execution from within ntdll. |
| Return address spoofing | Each call inserts an ntdll `ret` gadget as the first visible return frame, so a check of the first return address passes while the real return address sits one frame deeper. A deeper stack walk, or a shadow-stack comparison under CET, can still reach it. |
| Zero DFR symbols | The COFF relocation table contains no `NTDLL$Nt*` symbols. All module/function resolution uses PEB walk + DJB2 hashing. |
| Zero plaintext strings | `.rdata` contains no API names, DLL names, or sensitive strings. |

### Known Sigma Rule / Detection Logic Mappings

- No published Sigma rule names `NtSetTimer2` or WaitCompletionPacket as
  of December 2026, so none matches this specific chain.  Mandiant's capa
  rule for PoolParty's TP_TIMER variant does reference `NtSetTimer2`, but
  it requires `CreateThreadpoolTimer` and a remote-write call, neither of
  which the chain makes.
- Generic MEM_MAPPED executable region scanners (Moneta, pe-sieve) will
  flag the RX section view as a non-image executable mapping.  This is a
  structural property shared with any section-based shellcode staging.
- EDR behavioral correlation (chaining multiple events over time) sees 1
  ETW-TI event and zero kernel callbacks from this chain.
- BOF memory provenance: the BOF's own .text section runs from
  MEM_PRIVATE executable memory (heap), a structural constraint of the
  COFF loader, not specific to this BOF.

### What Is NOT Evaded

- The map-view event (ID 8) for the RX mapping is unavoidable.
- Point-in-time memory scanners (Moneta, pe-sieve, vmemscan) can detect
  the MEM_MAPPED RX region while it exists.
- Kernel ETW call stack collection (Elastic, 2025-2026) can capture the
  syscall-boundary stack for the `NtMapViewOfSection` RX call.
- The BOF's own .text section runs from MEM_PRIVATE (heap), which is
  inherently anomalous under memory provenance checks.

## Compatibility

| OS                        | Build    | Status  |
|---------------------------|----------|---------|
| Windows 11 Pro            | 26300    | Tested  |
| Windows 11                | 22000+   | Expected (Timer2 syscalls present) |
| Windows 10                | all      | Expected (Timer2 syscalls present) |
| Windows 8.1               | 9600     | Expected (Timer2 syscalls introduced) |
| Windows 8 and earlier     | N/A      | Not supported (no Timer2 syscalls) |
| x86 (32-bit)              | N/A      | Not supported (x64 only) |

The Timer2 system calls (`NtCreateTimer2`, `NtSetTimer2`) have existed since
Windows 8.1, and the WaitCompletionPacket system calls since Windows 8.
Microsoft documents the Win32 high-resolution timer flag
(`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`) only for Windows 10 version 1803
and later, but the BOF sets the high-resolution attribute through
`NtCreateTimer2` directly.  Only Build 26300 is tested; the other rows are
expected, not verified.

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc) and GNU objcopy.

```
cd src/timer-ghost
make
```

Produces `timer_ghost.x64.o`.

OPSEC verification (checks for DFR symbols, sensitive strings, CRT
helpers, and compiler identification sections):

```
make verify
```

Clean:

```
make clean
```


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
