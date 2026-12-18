# Porting BorrowSanitizer to macOS on Apple Silicon

This guide lists the smallest set of changes needed to get BSan running on
`aarch64-apple-darwin`, and the open problems that cannot be settled without a
Mac. Nothing here has been built or run on macOS.

Every claim about LLVM is tied to a line in the LLVM tree that BSan pins
(`llvm_sha` in `config.toml`, `1b9c0d5`). Links of the form `[L:path#Ln]` below
all share this prefix:

```
https://github.com/rust-lang/llvm-project/blob/1b9c0d5ff9bbe7634aead059efe6b11a7eeba145/
```

Items marked **Unverified** are inferences that no source confirmed.

## 1. How the upstream sanitizers start up on Darwin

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

BSan is closest to ASan structurally (it has `BsanInitFromRtl`,
`TryBsanInitFromRtl` and a `BSAN_DYNAMIC` define already), so the ASan pattern
is the smaller change:

1. A static initialiser in the dylib, under `BSAN_DYNAMIC`.
2. The existing `bsan.module_ctor` call to `__bsan_init`
   (`bsan-pass/BorrowSanitizer.cpp:553`) as a second trigger.
3. Init on first malloc-zone entry.
4. Early return to the real function from every other interceptor until init
   has finished.

## 2. Minimum changes

Ordered so that each step can be tested before the next.

### Step 1: let the build tooling accept the host

| File | Change |
|---|---|
| `bsan-script/src/main.rs:17` | Add `aarch64-apple-darwin` to `TARGETS`. |
| `bsan-script/src/commands.rs:483-498` | Stop assuming `libclang_rt.bsan-<arch>.a` under `lib/linux`. Darwin runtimes are named `<name>_<os>_dynamic` (`compiler-rt/cmake/Modules/AddCompilerRT.cmake#L229-L233`), and clang looks for `libclang_rt.<name>_osx_dynamic.dylib` under `lib/darwin` (`clang/lib/Driver/ToolChains/Darwin.cpp#L1522-L1546`). |
| `bsan-pass/CMakeLists.txt` | Add `-undefined dynamic_lookup` to the plugin's link flags on Apple so LLVM symbols resolve from rustc at load time. **Unverified** against this LLVM build. |
| `cargo-bsan/src/setup.rs:80` | Use `.dylib` for the plugin on macOS. `xb` already does (`bsan-script/src/commands.rs:593`). |
| `cargo-bsan/src/setup.rs:98-108` | Look up the Darwin runtime name instead of `…-<arch>.a`. |

### Step 2: make the C++ runtime compile and start

| File | Change |
|---|---|
| `bsan-rt/llvm-wrapper/bsan_shadow.h:34-105` | Add a `SANITIZER_APPLE && __aarch64__` layout. Starting hypothesis: reuse the existing x86-64 Linux layout unchanged, since it already ends at `0x8000_0000_0000`, the same limit TSan assumes on macOS arm64. See roadblock A. |
| `bsan-rt/llvm-wrapper/bsan_posix.cpp:2` | Widen the guard from `SANITIZER_LINUX` to POSIX. The code is the same pthread-key pattern ASan uses on Apple. `BlockSignals()` at line 32 needs a guard. |
| `bsan-rt/llvm-wrapper/bsan.cpp` | Add the `BSAN_DYNAMIC` static initialiser (model: `asan_rtl.cpp#L580-L592`). |
| `bsan-rt/llvm-wrapper/bsan.cpp:30-34` | The Rust anchor stays Linux-only; it is not needed once the Rust runtime is linked into the dylib (step 3). |
| `bsan-rt/llvm-wrapper/bsan_preinit.cpp` | No change. It is already guarded by `SANITIZER_CAN_USE_PREINIT_ARRAY`. |
| `bsan-rt/llvm-wrapper/bsan_interceptors.cpp:559-563` | Guard the `memalign`, `__libc_memalign` and `pvalloc` registrations with `SANITIZER_LINUX`, matching their definitions. |
| `bsan-rt/llvm-wrapper/bsan_interceptors.cpp` (malloc family) | On Apple, drop the plain `malloc`/`calloc`/`realloc`/`free` interceptors and add a `bsan_malloc_mac.cpp` that defines the `COMMON_MALLOC_*` macros and includes `sanitizer_malloc_mac.inc`. `asan_malloc_mac.cpp` is a 100-line template. Call `ReplaceSystemMalloc()` during init. |
| `bsan-rt/llvm-wrapper/bsan_interceptors.cpp` (common interceptors) | In `COMMON_INTERCEPTOR_ENTER`, return `REAL(func)` on Apple when the runtime is not initialised (model: `asan_interceptors.cpp#L128-L138`). |
| `bsan-rt/llvm-wrapper/bsan_shadow.cpp:183-198` | No change. The `personality` re-exec is already Linux-only, and Darwin has no equivalent to add. |

### Step 3: link the Rust half of the runtime

The C++ runtime provides weak empty definitions of `__bsan_*_impl` and expects
the Rust static library to override them at link time. With a dylib runtime,
the simplest arrangement is to link `libbsan_rt.a` **into the dylib**:

| File | Change |
|---|---|
| `bsan-script/src/commands.rs` | Build `bsan-rt` before compiler-rt on macOS and pass its path to CMake. |
| `bsan-rt/llvm-wrapper/CMakeLists.txt:79-96` | Add `-Wl,-force_load,<libbsan_rt.a>` to `LINK_FLAGS` in the `APPLE` branch. |
| `bsan-script/src/commands.rs:532` | The `llvm-objcopy -w -G __bsan_*` step needs checking on Mach-O, where C symbols carry a leading underscore. **Unverified.** |

`weak_symbols.txt` passes `-Wl,-U,<symbol>` for each listed name
(`compiler-rt/cmake/Modules/SanitizerUtils.cmake#L66-L69`). That only matters if
the Rust symbols are left undefined in the dylib, which this arrangement avoids.

### Step 4: teach the pass about Darwin

| File | Change |
|---|---|
| `bsan-pass/BorrowSanitizer.cpp:252-267` | Add a Darwin case to the OS switch with a `MemoryMapParams` that matches the layout from step 2. |
| `bsan-pass/BorrowSanitizer.cpp:3246-3259` | Return `VarArgNoOpHelper` for Darwin. The AArch64 helper assumes the standard `va_list`; Apple's ABI differs (see roadblock C). |
| `bsan-pass/BorrowSanitizer.cpp:582-592` | Match Mach-O constructor sections as well as `.init_array`. **Unverified** which section names rustc emits there. |

### Step 5: fix the driver's link line

All in `cargo-bsan/src/phases.rs`:

| Lines | Change |
|---|---|
| 68 | Do not pass `BSAN_SYSTEM_LIBS` on macOS. |
| 349-353, 384-387 | Link the dylib by path and add an rpath to its directory, as clang does for sanitizer dylibs (`clang/lib/Driver/ToolChains/Darwin.cpp#L1496-L1506`). Drop `-u __bsan_preinit_anchor`. |
| 355-365, 388-398 | No-op mode uses `--defsym`, which lld's Mach-O port does not define; it offers `-alias` (`lld/MachO/Options.td#L643-L646`). See roadblock F. |
| 369-374 | The LTO flags can stay: lld's Mach-O port defines `--lto-O`, `--lto-newpm-passes=` and `--load-pass-plugin` (`lld/MachO/Options.td#L95`, `#L197`, `#L201`). |

## 3. Roadblocks

These need a Mac to resolve. They are ordered by how likely they are to force a
design change.

### A. Is a fixed layout viable?

- BSan needs fixed shadow, origin, metadata and allocator regions. ASan avoids
  the question on Apple arm64 by picking its shadow at run time; BSan's
  XOR mapping cannot do that without a redesign.
- TSan shows a fixed 47-bit layout works on macOS arm64, but its low
  application range is 2 TB (`tsan_platform.h#L79-L80`) where BSan's x86-64
  `app-1` is 1 TB. Whether anything maps between 1 TB and 2 TB is **unverified**.
- There is no re-exec fallback on Darwin, so a layout that does not fit is a
  fatal start-up error.

### B. Thread-locals read by instrumented code

- The pass reads `__bsan_param_tls`, `__bsan_marker` and others directly, with
  the initial-exec TLS model (`bsan-pass/BorrowSanitizer.cpp:109-115`).
- Neither ASan nor TSan instrumentation does this on Darwin, and MSan, which
  does, is not supported there
  ([Clang docs](https://clang.llvm.org/docs/MemorySanitizer.html)). There is no
  upstream precedent.
- dyld allocates a thread's TLS block lazily on first access
  ([dyld `threadLocalVariables.c`](https://opensource.apple.com/source/dyld/dyld-195.5/src/threadLocalVariables.c.auto.html)).
  If that allocation goes through the interposed `malloc`, BSan's own
  interceptor would touch the same thread-locals while they are being created.
  **Unverified**, but it is the reason to test this early.
- TSan's answer is a pthread key plus a static main-thread state. Adopting that
  would change how the pass passes provenance across calls.

### C. Variadic functions

- Apple's arm64 ABI always puts variadic arguments on the stack
  ([Apple](https://developer.apple.com/tutorials/data/documentation/xcode/writing-arm64-code-for-apple-platforms.md)),
  and `va_list` is a plain `char*`
  ([JDK-8263512](https://bugs.openjdk.org/browse/JDK-8263512)).
- MSan's pass selects its AArch64 helper for any AArch64 triple with no Darwin
  check (`MemorySanitizer.cpp#L9436-L9437`), so there is no upstream Darwin
  helper to port.
- The no-op helper gets things running; correct provenance for variadics needs
  a new helper.

### D. Allocation provenance through the malloc zone

- BSan's interceptors write the returned pointer's provenance into the return
  slot, and decide whether the caller is instrumented by comparing
  `__bsan_marker` with the function's address (`INST_CALLER`,
  `bsan_interceptors.h:4`).
- With a malloc zone, allocations arrive through zone callbacks, not through a
  function the caller named. Whether the marker comparison still holds under
  dyld interposition is **unverified**.

### E. Threads not created through `pthread_create`

- BSan registers threads in its `pthread_create` interceptor.
- On Darwin, Grand Central Dispatch creates worker threads itself. ASan handles
  this with dispatch interceptors (`asan_mac.cpp#L162-L176`), and TSan with a
  pthread introspection hook (`tsan_platform_mac.cpp#L260-L266`).
- BSan needs one of the two before any program using libdispatch will work.

### F. No-op mode

- With the Rust runtime inside the dylib, defining the anchor symbol to zero no
  longer removes it. No-op mode needs a second dylib built without the Rust
  half, or a run-time switch.

### G. Toolchain, CI and tests

- The nightly clang build already targets `aarch64-apple-darwin`
  (`.github/workflows/nightly.yml:57`). Whether `xb setup` can fetch every
  other toolchain component for that target is **unverified**.
- There is no macOS job in `ci.yml`, `image.yml` or the bench workflows.
- UI test expectations may need per-platform variants.

## 4. Suggested first experiments on a Mac

1. Build the runtime dylib alone (steps 1 and 2) and load it into a trivial
   uninstrumented C program. This tests the layout (A) and start-up.
2. Add a thread-local read from a second image before `main` and from a new
   thread. This tests B without involving the pass.
3. Only then instrument a Rust "hello world" (steps 3 to 5).
