# Porting BorrowSanitizer to macOS on Apple Silicon

This guide lists the smallest set of changes needed to get BSan running on
`aarch64-apple-darwin`, what has already been tried, and the open problems that
need a Mac to settle. Nothing here has been built or run on macOS.

**What it was checked against**

- BSan: upstream [`BorrowSanitizer/bsan`](https://github.com/BorrowSanitizer/bsan)
  `main` at `c2f69b21` (2026-12-28). All BSan paths and line numbers refer to
  that commit, not to older forks, where `llvm-rt/` is `bsan-rt/llvm-wrapper/`
  and `llvm-pass/` is `bsan-pass/`.
- Ian McCormack's branch
  [`icmccorm/support-macos`](https://github.com/BorrowSanitizer/bsan/tree/icmccorm/support-macos)
  at `51db2b95` (2026-08-31), called "the branch" below.
- LLVM: the nightly pin in `config.toml`, `92e03af`. LLVM paths are relative to
  `https://github.com/rust-lang/llvm-project/blob/92e03afdfa564c44fe05fac9cc43180df9a9859d/`.

Items marked **Unverified** are inferences that no source confirmed.

## 1. Where things stand

| Work | State |
|---|---|
| Building clang for Darwin ([#331](https://github.com/BorrowSanitizer/bsan/pull/331)) | On `main`. The PR shows as closed, but its commits landed through [#332](https://github.com/BorrowSanitizer/bsan/pull/332). |
| Start-up refactor and `SANITIZER_LINUX` guards ([#333](https://github.com/BorrowSanitizer/bsan/pull/333)) | On `main`. Described as "helpful for eventual macOS support". |
| Building the plugin and runtime on macOS (the branch) | Not merged, no PR, no recorded reason for stopping. |
| Accepting Darwin in the LLVM pass | Not started. |
| `cargo-bsan` support | Not started. |

The branch cannot run an instrumented program:

- The pass still stops with "unsupported operating system" on Darwin.
- The branch's `xb` sets one `BSAN_RT` variable, but its `cargo-bsan` still
  reads `BSAN_RT_LLVM` and `BSAN_RT_RUST`.

It is 133 commits behind `main` and conflicts in 14 files, mostly because of
the directory renames. Re-apply its changes by hand instead of merging it.

Rust's CI publishes the toolchain archives `xb setup` needs (`rust` and
`rust-dev`) for `aarch64-apple-darwin` at the pinned commit. Whether the
matching clang archive is in BSan's GitHub releases is **unverified**.

## 2. How the upstream sanitizers start up on Darwin

Mach-O has no `.preinit_array`. `SANITIZER_CAN_USE_PREINIT_ARRAY` is 1 only for
Linux, Fuchsia, NetBSD and Solaris, and the comment above it reads
`FIXME: do we have anything like this on Mac?`
(`compiler-rt/lib/sanitizer_common/sanitizer_internal_defs.h#L113-L123`). Both
`asan_preinit.cpp` and `tsan_preinit.cpp` are empty on Darwin as a result.

### ASan

| Mechanism | Source |
|---|---|
| A static object in the dynamic runtime whose constructor calls `AsanInitFromRtl()`. It is compiled only when `ASAN_DYNAMIC` is set. | `compiler-rt/lib/asan/asan_rtl.cpp#L580-L592` |
| The runtime is always a dylib on Apple: the CMake `APPLE` branch builds `clang_rt.asan` as `SHARED`. `asan_mac.cpp` says "Mac does not support static linkage anyway." | `compiler-rt/lib/asan/CMakeLists.txt#L276-L299`, `compiler-rt/lib/asan/asan_mac.cpp#L61` |
| The pass emits `asan.module_ctor`, which calls `__asan_init`. | `llvm/lib/Transforms/Instrumentation/AddressSanitizer.cpp#L2861-L2895` |
| Malloc entry points initialise the runtime on first use: `COMMON_MALLOC_ENTER` is `AsanInitFromRtl()`. | `compiler-rt/lib/asan/asan_malloc_mac.cpp#L25-L29` |
| Other interceptors do **not** initialise on Apple. If the runtime is not ready they call the real function. | `compiler-rt/lib/asan/asan_interceptors.cpp#L128-L138` |
| The reason is given for `strcpy`: it "is called from `malloc_default_purgeable_zone()` in `ReplaceSystemAlloc()` on Mac", that is, during init itself. | `compiler-rt/lib/asan/asan_interceptors.cpp#L628-L632` |
| Init registers a malloc zone (`ReplaceSystemMalloc`) before mapping shadow memory. | `compiler-rt/lib/asan/asan_rtl.cpp#L477-L493`, `compiler-rt/lib/sanitizer_common/sanitizer_malloc_mac.inc#L423-L428` |
| Interceptors need no runtime registration: `ASAN_INTERCEPT_FUNC` is empty on Apple. | `compiler-rt/lib/asan/asan_interceptors.h#L176-L179` |
| No ASLR re-exec: `TryReExecWithoutASLR()` is an empty function marked "Not used". | `compiler-rt/lib/asan/asan_mac.cpp#L58-L59` |
| Shadow offset is chosen at run time on Apple arm64 (`ASAN_SHADOW_OFFSET_DYNAMIC`), by searching for a free range. | `compiler-rt/lib/asan/asan_mapping.h#L207-L208`, `compiler-rt/lib/asan/asan_mac.cpp#L52-L56` |
| Thread-specific data uses a pthread key. | `compiler-rt/lib/asan/asan_posix.cpp#L116-L131` |

### TSan

| Mechanism | Source |
|---|---|
| The pass emits `tsan.module_ctor`, which calls `__tsan_init`. | `llvm/lib/Transforms/Instrumentation/ThreadSanitizer.cpp#L179-L183` |
| `__tsan_init` is `Initialize(cur_thread_init())`; `Initialize` returns early if already run. | `compiler-rt/lib/tsan/rtl/tsan_interface.cpp#L23`, `compiler-rt/lib/tsan/rtl/tsan_rtl.cpp#L709-L712` |
| Every interceptor calls `LazyInitialize`, which is compiled in whenever preinit is unavailable. | `compiler-rt/lib/tsan/rtl/tsan_rtl.h#L691-L698`, `compiler-rt/lib/tsan/rtl/tsan_interceptors_posix.cpp#L282` |
| Before the pthread key exists, `cur_thread()` returns a static `main_thread_state`, because "some interceptors get called before libpthread has been initialized". | `compiler-rt/lib/tsan/rtl/tsan_platform_mac.cpp#L48-L105` |
| The plain `malloc` interceptors are excluded on Apple; the malloc zone is used instead. | `compiler-rt/lib/tsan/rtl/tsan_interceptors_posix.cpp#L663-L664`, `compiler-rt/lib/tsan/rtl/tsan_malloc_mac.cpp#L24-L25` |
| No re-exec and no ASLR handling: `ReExec()` is `UNIMPLEMENTED()` and `CheckASLR()` is empty on Darwin. | `compiler-rt/lib/sanitizer_common/sanitizer_mac.cpp#L461-L467` |
| On macOS arm64 TSan uses the fixed 47-bit `Mapping48AddressSpace`. The small `MappingAppleAarch64` layout is for iOS devices only. | `compiler-rt/lib/tsan/rtl/tsan_platform.h#L800-L803` |
| Init fails hard if the layout does not fit ("found incompatible memory layout"). | `compiler-rt/lib/tsan/rtl/tsan_platform_mac.cpp#L250-L256` |
| I found no `__attribute__((constructor))` in the TSan runtime files I searched. | grep over `compiler-rt/lib/tsan/rtl/*.cpp` |

### Shared machinery

- **Interposition.** macOS's two-level namespace hides replacement functions,
  so the runtime is a dylib with a `__DATA,__interpose` section
  (`compiler-rt/lib/interception/interception.h#L113-L153`).
- **Load-order check.** `InitializePlatformEarly` verifies the interceptors
  work and reports that the runtime may be "loaded too late (e.g. via dlopen)"
  (`compiler-rt/lib/sanitizer_common/sanitizer_mac.cpp#L966-L1013`).
- **Address-space limit.** `GetMaxUserVirtualAddress()` returns `(1 << 47) - 1`
  on 64-bit macOS (`compiler-rt/lib/sanitizer_common/sanitizer_mac.cpp#L1251-L1261`).

### What BSan should copy

BSan is closest to ASan: it already has `BsanInitFromRtl`, `TryBsanInitFromRtl`
and a `BSAN_DYNAMIC` define. Use the same four triggers:

1. A static initialiser in the dylib, under `BSAN_DYNAMIC`.
2. The existing `bsan.module_ctor` call to `__bsan_init`.
3. Initialisation on the first intercepted malloc call.
4. Every other interceptor calls the real function until start-up finishes.

## 3. Minimum changes

"Branch" means Ian's branch already has this change and it can be carried over.

### Step 1: build the plugin and runtime

| File | Change | Source |
|---|---|---|
| `bsan-script/src/main.rs:17` | Add `aarch64-apple-darwin` to `TARGETS`. | Branch |
| `llvm-pass/CMakeLists.txt` | Link the plugin with `-undefined dynamic_lookup` on Darwin. | Branch |
| `bsan-script/src/commands.rs`, `LlvmRt::cmake` | Set `COMPILER_RT_ENABLE_MACCATALYST=OFF` and `DARWIN_osx_ARCHS=arm64`. | Branch |
| `bsan-script/src/commands.rs`, `LlvmRt::artifact` and `build` | On macOS, expect `libclang_rt.bsan_osx_dynamic.dylib` under `lib/darwin`. | Branch |
| `bsan-script/src/commands.rs`, `BsanRt::build` | Mach-O symbols have an extra leading underscore, so pass `___bsan_*` to `llvm-objcopy -G`. With `__bsan_*` every symbol is hidden. | Branch |
| `llvm-rt/CMakeLists.txt:84` | Remove `add_weak_symbols("bsan" …)`. It reads `weak_symbols.txt`, which was deleted in [#377](https://github.com/BorrowSanitizer/bsan/pull/377), so configuring on macOS should fail. | New |

### Step 2: link the Rust runtime into the dylib

The C++ runtime has weak empty versions of the Rust entry points, so the Rust
archive must be pulled in explicitly.

| File | Change | Source |
|---|---|---|
| `bsan-script/src/commands.rs`, `LlvmRt::build` | Build `bsan-rt` first, then link `libbsan_rt.a` into the dylib. The branch does this through `CMAKE_SHARED_LINKER_FLAGS`. | Branch |
| `llvm-rt/bsan.cpp:38-42` | Enable the Rust anchor on Apple too. It has been Linux-only since #333; the branch predates that and relied on it. Without the anchor or `-force_load`, the linker can silently skip the archive. | New |

### Step 3: make the runtime compile

| File | Change | Source |
|---|---|---|
| `llvm-rt/bsan_platform.h:47-110` | Add an Apple arm64 memory layout. Use the one below, not the x86-64 one the branch reuses. | New |
| `llvm-rt/bsan_linux.cpp` | Share the thread-specific-data functions with Apple, and guard `BlockSignals()`. Keep `membarrier` Linux-only; see roadblock A. | Partly branch |
| `llvm-rt/bsan_interceptors.h:19-38` | Make the `BSAN_INTERCEPT_FUNC*` macros empty on Apple, where dyld installs interceptors. This also covers the `memalign`, `__libc_memalign` and `pvalloc` registrations. | Branch |
| `llvm-rt/bsan_interceptors.cpp:230` | Guard `malloc_usable_size`, a glibc function. | New |
| `llvm-rt/bsan_interceptors.cpp:374` | Make `miri_promise_symbolic_alignment` a plain exported function on Apple. The Apple `INTERCEPTOR` macro takes the address of the original (`compiler-rt/lib/interception/interception.h#L141-L155`), and this one has no original. | New |

### Memory layout for step 3

The x86-64 layout does not work unchanged. macOS's nano allocator prefers a
fixed region from `0x600000000000`
([`nano_zone_common.h`](https://github.com/apple-oss-distributions/libmalloc/blob/main/src/nano_zone_common.h))
that can reach `0x700000000000`
([`nanov2_zone.h`](https://github.com/apple-oss-distributions/libmalloc/blob/main/src/nanov2_zone.h)),
and the x86-64 layout claims or blocks all of it. This layout treats that region
as application memory instead, so it does not matter which side starts first:

```cpp
const MappingDesc kMemoryLayout[] = {
    {0x000000000000ULL, 0x020000000000ULL, MappingDesc::APP, "app-low"},
    {0x020000000000ULL, 0x040000000000ULL, MappingDesc::ORIGIN, "origin-low"},
    {0x040000000000ULL, 0x050000000000ULL, MappingDesc::METADATA, "metadata"},
    {0x050000000000ULL, 0x200000000000ULL, MappingDesc::INVALID, "invalid"},
    {0x200000000000ULL, 0x220000000000ULL, MappingDesc::SHADOW, "shadow-low"},
    {0x220000000000ULL, 0x400000000000ULL, MappingDesc::ORIGIN, "origin-high"},
    {0x400000000000ULL, 0x5e0000000000ULL, MappingDesc::SHADOW, "shadow-high"},
    {0x5e0000000000ULL, 0x600000000000ULL, MappingDesc::INVALID, "invalid"},
    {0x600000000000ULL, 0x700000000000ULL, MappingDesc::APP, "app-nano"},
    {0x700000000000ULL, 0x740000000000ULL, MappingDesc::ALLOCATOR, "allocator"},
    {0x740000000000ULL, 0x7e0000000000ULL, MappingDesc::APP, "app-high"},
    {0x7e0000000000ULL, 0x800000000000ULL, MappingDesc::INVALID, "invalid"}};

#define MEM_TO_SHADOW(mem) (((uptr)(mem)) ^ 0x200000000000ULL)
#define SHADOW_TO_ORIGIN(shadow) (((uptr)(shadow)) - 0x1e0000000000ULL)

const uptr kAllocatorSpace = 0x700000000000ULL;
const uptr kAllocatorSpaceSize = 0x40000000000ULL; // 4T.
const uptr kMetadataSpace = 0x040000000000ULL;
```

The matching pass constants are `AndMask = 0`, `XorMask = 0x200000000000`,
`ShadowBase = 0` and `OriginBase = -0x1e0000000000` (as a wrapping `uint64_t`).

**Why a fixed layout, like TSan's.** ASan searches for a free gap at start-up,
which works because its shadow is 1/8 the size of application memory. BSan needs
two bytes per byte, so covering all 128 TB would take 256 TB. TSan's own
addresses do not fit either: it blocks `0x5a00…` to `0x7200…`, which includes the
nano region, and exits if anything is already mapped there
(`compiler-rt/lib/tsan/rtl/tsan_platform_posix.cpp#L103-L155`).

The table passes the logic of `CheckMemoryLayout` (`llvm-rt/bsan_shadow.cpp:22`),
and no regions overlap. **Unverified** until it runs on a Mac:

- Nothing is already mapped in the shadow, origin, metadata or invalid ranges.
- macOS allows 64 TB of shadow and origin to be reserved. TSan reserves 40 TB.

### Step 4: make the runtime start

| File | Change | Source |
|---|---|---|
| `llvm-rt/bsan.cpp` | Add the `BSAN_DYNAMIC` static initialiser (model: `compiler-rt/lib/asan/asan_rtl.cpp#L580-L592`). | New |
| New `llvm-rt/bsan_malloc_mac.cpp` | Define the `COMMON_MALLOC_*` macros and include `sanitizer_malloc_mac.inc`, using `asan_malloc_mac.cpp` as the template. Exclude the existing malloc-family interceptors on Apple, and call `ReplaceSystemMalloc()` during start-up. | New |
| `llvm-rt/bsan_interceptors.cpp:418-424` | On Apple, call the real function if the runtime is not ready, instead of trying to start it (model: `compiler-rt/lib/asan/asan_interceptors.cpp#L128-L138`). | New |

### Step 5: teach the pass about Darwin

| File | Change |
|---|---|
| `llvm-pass/BorrowSanitizer.cpp:278-293` | Accept Darwin on aarch64, with constants that match the layout from step 3. |
| `llvm-pass/BorrowSanitizer.cpp:3575-3588` | Use `VarArgNoOpHelper` on Darwin at first; see roadblock D. |
| `llvm-pass/BorrowSanitizer.cpp:586-595` | Recognise Mach-O constructor sections as well as `.init_array`. **Unverified** which section names rustc emits. |

### Step 6: teach `cargo-bsan` about Darwin

| File | Change |
|---|---|
| `cargo-bsan/src/setup.rs:76` | Look for the plugin with a `.dylib` extension. `xb` already builds that name. |
| `cargo-bsan/src/setup.rs:85-113` | Look for the single runtime dylib, and stop requiring `libbsan_rt.a`. |
| `cargo-bsan/src/phases.rs`, `bsan_rustflags` | Link the dylib and add an rpath to its directory, as clang does (`clang/lib/Driver/ToolChains/Darwin.cpp#L1496-L1506`). Drop `-lstatic`, `-u,__bsan_preinit_anchor` and the separate Rust runtime. |
| `cargo-bsan/src/phases.rs`, `bsan_ldflags` | Same, and skip `BSAN_SYSTEM_LIBS` with its `--push-state,--no-as-needed`, which are ELF linker options. |

The LTO flags can stay: lld's Mach-O port has `--lto-O`, `--lto-newpm-passes=`
and `--load-pass-plugin` (`lld/MachO/Options.td#L95`, `#L197`, `#L201`).

## 4. Roadblocks

Ordered by how likely they are to force a design change.

### A. The garbage collector depends on Linux `membarrier`

Added in #377, after the branch was written. The collector sets a flag and
calls `Membarrier()` (`llvm-rt/bsan_global.cpp:33-38`). This lets threads skip
a hardware fence on a hot path (`llvm-rt/bsan_thread.cpp:192-214`). None of the
compiler-rt files checked for this guide use `membarrier`.

- **Simplest fix:** on Apple, use a sequentially consistent fence on both
  sides: in place of `Membarrier()`, and in place of the
  `atomic_signal_fence` in `TryEnterUnsafeMode`. This is the standard form of
  the same algorithm. The cost is a real fence on the hot path.
- **Related slowdown:** on Darwin, sanitizer_common's `FutexWait` only yields
  and `FutexWake` does nothing
  (`compiler-rt/lib/sanitizer_common/sanitizer_mac.cpp#L500-L505`). Threads
  waiting for the collector will spin. That is correct, but wasteful.

### B. Thread-locals read by instrumented code

- The pass reads `__bsan_marker`, `__bsan_param_tag_tls`, `__bsan_shadow_stack`
  and others directly (`llvm-pass/BorrowSanitizer.cpp:714-724`), using the
  initial-exec model (line 135). How that lowers on Mach-O is **unverified**.
- MSan works this way but does not support macOS
  ([Clang docs](https://clang.llvm.org/docs/MemorySanitizer.html)), so there is
  no upstream example.
- dyld allocates a thread's storage on first access
  ([dyld source](https://opensource.apple.com/source/dyld/dyld-195.5/src/threadLocalVariables.c.auto.html)).
  If that goes through the intercepted `malloc`, BSan would touch the same
  thread-locals while they are being created. **Unverified**, so test it early.

### C. Recognising instrumented callers of `malloc`

- `INST_CALLER(malloc)` compares the function address the caller stored in
  `__bsan_marker` with `malloc` as seen inside the runtime
  (`llvm-rt/bsan_interceptors.h:12`, `llvm-rt/bsan.cpp:307-319`).
- On Apple, `REAL(x)` is just `x`
  (`compiler-rt/lib/interception/interception.h#L276`), so inside the runtime
  that name means the real `malloc`. Instrumented code probably stores the
  wrapper's address instead. The comparison would then fail and allocations
  would get no provenance. **Unverified.**
- Likely fix: accept `WRAP(malloc)` as well.
- `sanitizer_malloc_mac.inc` uses the same macro for `malloc` and for the zone
  callback `__sanitizer_mz_malloc` (lines 135-139 and 206-210), so the
  provenance code must handle being called from either.

### D. Variadic functions

- Apple always passes variadic arguments on the stack
  ([Apple](https://developer.apple.com/tutorials/data/documentation/xcode/writing-arm64-code-for-apple-platforms.md)),
  and `va_list` is a plain `char*`
  ([JDK-8263512](https://bugs.openjdk.org/browse/JDK-8263512)).
- MSan uses its AArch64 helper for every AArch64 target with no Darwin check
  (`llvm/lib/Transforms/Instrumentation/MemorySanitizer.cpp#L9436-L9437`), so
  there is nothing upstream to port.
- The no-op helper is enough to get running. Tracking variadics needs a new one.

### E. Threads not created through `pthread_create`

BSan registers threads in its `pthread_create` interceptor, but Grand Central
Dispatch creates its own workers. ASan intercepts the dispatch functions
(`compiler-rt/lib/asan/asan_mac.cpp#L162-L219`) and TSan installs a pthread
hook (`compiler-rt/lib/tsan/rtl/tsan_platform_mac.cpp#L260-L266`). BSan needs
one of the two.

### F. No-op mode

It relies on `--defsym` to leave out the Rust runtime. lld's Mach-O port has no
such option, and the Rust runtime will already be inside the dylib. This needs
a second dylib or a run-time switch, and can wait.

### G. CI and tests

There is no macOS job in the CI, image or benchmark workflows. UI test
expectations may need macOS variants.

## 5. Suggested order of work

1. Ask Ian why the branch stopped, and whether it ever ran.
2. Do steps 1 to 4, then load the dylib into a plain C program. This confirms
   the memory layout. If it fails, retry with `MallocNanoZone=0` to see whether
   the nano allocator is involved.
3. Read a thread-local from a second image before `main`, and from a new
   thread. This tests roadblock B without the pass.
4. Do steps 5 and 6, then run an instrumented Rust "hello world" and check that
   `malloc` returns real provenance (C).
5. Run a multi-threaded program that triggers the collector (A).
