# Reverse Engineering My Own License Checker

## Summary

I wrote a small C license-checking program, compiled it three ways with MinGW
(MSYS2 UCRT64) on Windows, and then reverse engineered my own binary from
scratch: static analysis in Ghidra on a stripped build only, verification
against a debug build, dynamic analysis in GDB, and a Python keygen written
entirely from my reverse-engineering notes — not from the source. I then
compared the `-O0` and `-O2` builds instruction-by-instruction to see what the
optimizer changed, and found three ways the key-validation logic can be
defeated without ever deriving the username hash algorithm directly.

**Note on process:** I used an AI assistant as a technical mentor throughout —
for hints when I was stuck, for sanity-checking my hypotheses against the
instructions I pasted, and for help structuring this report. The reverse
engineering, the struct recovery, the keygen, and all the test design and
execution are my own work. Where the assistant's guesses were wrong, I've
left that in below, because it happened more than once and it's part of an
honest account of the process.

---

## 1. Setup

**Source:** a single `license.c`, compiled three ways:

```
gcc -O0 -g license.c -o debug
gcc -O2      license.c -o optimized
gcc -O2 -s   license.c -o stripped
```

**Compiler:** GCC 15.2.0 (Rev8, Built by MSYS2 project), MinGW-w64 UCRT64
target, producing PE `.exe` files.

**Build sizes:**

| Build | Size (bytes) |
|---|---:|
| `debug.exe` | 141,595 |
| `optimized.exe` | 138,832 |
| `stripped.exe` | 18,944 |

**Rules I set for myself:**

- Static analysis happens on `stripped.exe` only, first. No looking at
  `debug.exe` or `license.c` until I'd written down my own conclusions.
- Every hypothesis gets written down *before* I check it, so a correct
  prediction actually means something.
- The keygen gets written from my reverse-engineering notes alone, and only
  then tested against the real binary.

Tooling: Ghidra for static analysis, GDB (MSYS2 UCRT64 build) for dynamic
analysis, Python 3 for the keygen and test harness, WSL bash for running the
Windows binaries and scripting the tests.

---

## 2. Triage

Running `strings -n 6` on `stripped.exe` and filtering for anything
program-relevant turned up:

```
ADMIN features unlocked
PRO features unlocked
FREE features unlocked
usage: %s <username> <TYPE-HEXCODE>
username too long
invalid key format
unknown license type
invalid code
invalid license
```

I used the three "features unlocked" strings to find the three handler
functions by cross-reference, and the `usage:` string to find `main` — the
function referencing it also referenced the username-too-long string and took
what looked like `argc`/`argv`-shaped arguments.

**Mistake #1:** my first pass at labeling `main` accidentally put the label
on the usage string itself instead of on the function. I caught this when the
Symbol Table showed two things named `main`, and fixed it by deleting the
stray label.

### Imports

I expanded Ghidra's Symbol Tree → Imports and split what I found into three
groups.

**Used directly by `main`:**

| DLL | Function | Role |
|---|---|---|
| API-MS-WIN-CRT-STRING | `strlen` | username length check |
| API-MS-WIN-CRT-STRING | `strncmp` | compares key prefix to FREE/PRO/ADMIN |
| API-MS-WIN-CRT-PRIVATE | `strchr` | finds the `-` separator |
| API-MS-WIN-CRT-CONVERT | `strtoul` | parses the hex code |
| API-MS-WIN-CRT-STDIO | `__acrt_iob_func` | retrieves the stderr stream |
| API-MS-WIN-CRT-STDIO | `fwrite` | writes error messages |
| API-MS-WIN-CRT-STDIO | `puts` | prints license-handler and failure messages |

**Reached through local wrappers, not called directly:**

`snprintf` and `fprintf` do not appear in the import table by those names.
Both are compiled as small local functions in `.text` (at `0x1400025C0` and
`0x140002620` respectively) that call the imported
`__stdio_common_vsprintf` / `__stdio_common_vfprintf`. I confirmed this by
opening both wrapper functions directly rather than trusting the decompiler's
naming of the calls in `main`.

The `snprintf` wrapper calls a one-instruction helper
(`FUN_140002670: LEA RAX,[DAT_140003050]`) that returns a fixed options word
(`0x24`), then ORs in `0x02` before calling `__stdio_common_vsprintf`. Cross-
referencing the MSYS2 UCRT64 header `corecrt_stdio_config.h`:

```
0x0002  _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR
0x0004  _CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS
0x0020  _CRT_INTERNAL_PRINTF_STANDARD_ROUNDING
```

`0x24 = 0x20 + 0x04`, and the `| 0x02` added by the wrapper selects standard
(C99) `snprintf` semantics. This is a compiled-in header default, not
anything specific to this program.

**CRT startup / runtime noise** (not called from `main`): CRT
initialization and cleanup (`_initterm`, `_cexit`, `_exit`, `exit`, `abort`,
`signal`...), heap functions (`malloc`/`calloc`/`free`), TLS and
critical-section functions from `KERNEL32.DLL`, and locale/math setup
(`_configthreadlocale`, `__setusermatherr`). None of this is specific to the
license-checking logic; it's what any MinGW UCRT64 executable links in.

---

## 3. Static analysis — `main` (stripped build)

After renaming `FUN_1400028c0` to `main` and fixing its signature
(`int main(int argc, char **argv)`), the decompiled structure is:

1. `argc != 3` → usage message to stderr, return 1.
2. `strlen(argv[1]) > 31` → "username too long".
3. `snprintf(name, 0x20, "%s", argv[1])` copies the username into a 32-byte
   buffer.
4. `strchr(argv[2], '-')` — missing dash → "invalid key format".
5. The prefix length before the dash (4, 3, or 5 bytes) plus a
   case-sensitive `strncmp` against `"FREE"`, `"PRO"`, `"ADMIN"` selects a
   type index: FREE = 0, PRO = 1, ADMIN = 2. Anything else → "unknown
   license type".
6. `strtoul(dash+1, &end, 16)` parses the code. Empty input, trailing
   characters, or a value above `0xFFFF` → "invalid code".
7. The username and type are stored into a struct, the expected code is
   derived, and the two are compared.

### Struct recovery

My first hypothesis was a packed 35-byte struct (`char name[32]` + `uint8_t
type` + `uint16_t code` = 32+1+2). The actual stack layout disagreed: Ghidra's
own frame showed a 4-byte slot for `type`, not 1. I checked the two writes
that stored the type and code:

```
1400029c2   MOV  byte ptr [RSP+0x50], <type index>     ; offset 32 from name
1400029c6   MOV  word ptr [RSP+0x52], R8W               ; offset 34 from name
```

Byte at +32, word at +34 — offset 33 is never written. That's alignment
padding for the `uint16_t`, which makes the real layout:

```
struct license_t {
    char     name[32];  // offset 0
    uint8_t  type;       // offset 32
    uint8_t  pad;         // offset 33 (never written, alignment only)
    uint16_t code;        // offset 34
};                        // sizeof = 36
```

I defined this struct in Ghidra and applied it to the stack variable. My
first attempt put the fields in the wrong order, which produced nonsense
field accesses (the loop appeared to read the username through the `code`
field) even though the struct's *size* was already correct — a reminder that
getting the size right doesn't mean the layout is right. Reordering the
fields to match the actual offsets cleaned up the decompilation completely:
the two raw `CONCAT`-style bit-gluing expressions the decompiler had been
showing turned into plain `name.type = ...` and `name.code = ...`
assignments.

### The hash loop

```
1400029e0   XOR   acc, char            ; acc ^= name[i]
1400029e6   XOR   acc, 0xD2A6          ; acc ^= constant
1400029eb   IMUL  acc, acc, 0x255      ; acc *= 597   (32-bit multiply)
1400029f1   SHR   acc, 0x5             ; acc >>= 5
1400029f4   MOVZX acc, acc[0:15]       ; acc &= 0xFFFF
```

behind a do-while loop, guarded by a `name[0] == 0` pre-check so an empty
username skips the loop entirely and leaves the accumulator at 0. The
truncation to 16 bits happens *after* the shift, each iteration, not before.
Overflow before the mask isn't possible: the accumulator is at most 16 bits
going in, XOR doesn't grow it, and `0xFFFF * 597 ≈ 39,000,000` fits
comfortably in the 32-bit multiply.

I predicted, by hand, that for the single-character username `"A"`
(`0x41`):

```
0x41 ^ 0xD2A6 = 0xD2E7
0xD2E7 * 597  = 32,232,627
32,232,627 >> 5 = 1,007,269
1,007,269 & 0xFFFF = 0x5EA5  (24229 decimal)
```

This prediction was later confirmed directly in GDB (Section 5) before I
ever opened the source.

### Type adjustment and comparison

Past the loop, the type index selects one of three adjustments to the
accumulator:

```
type == 0 (FREE):   acc ^= 0x1111
type == 1 (PRO):     acc ^= 0x2222
type == 2 (ADMIN):  acc += 0x3333     (no mask here — 32-bit add)
```

The optimizer compiled the 0/2 choice into a branchless `CMOVNZ` rather than
a conditional branch. The comparison against the supplied code is a strict
16-bit compare:

```
140002a1a   CMP   R8W, acc[0:15]
140002a1e   JNZ   <invalid license>
```

This is where the ADMIN addition actually gets truncated to 16 bits — not
inside the adjustment step itself, since the add is done at 32 bits. I
initially assumed (and was corrected on, see Section 7) that the truncation
point differed between the `-O0` and `-O2` builds; it doesn't. In both
builds, the only place the ADMIN sum is forced into 16 bits is this final
compare.

A match calls through a function-pointer table:

```
0x1400040e0:  [0] -> free_mode
              [1] -> pro_mode
              [2] -> admin_mode
```

indexed directly by the stored type byte, matching the index assignment from
the `strncmp` branches.

**Mistakes along the way:** I initially wrote the ADMIN type index as 3
instead of 2 in my notes (the table and the `strncmp` branches both use 0/1/2
with no index 3); and my first keygen description claimed "the type
parameter does not affect the calculation," which the disassembly directly
contradicts once the type-adjustment block is accounted for.

---

## 4. Verification against the debug build

I committed the hypothesis table (with the "debug evidence" column left
blank) before opening `debug.exe`, so the predictions below were locked in
first.

| Area | Hypothesis (from stripped build) | Debug build evidence | Result |
|---|---|---|---|
| Struct layout | 36 bytes, pad at offset 33 | `u.type` at `[RBP-0x20]` (byte), `u.code` at `[RBP-0x1e]` (word), base `[RBP-0x40]` — same gap | Confirmed |
| `derive_code`/`parse_type` | Separate functions at `-O0`, real calls | `CALL parse_type` at `0x140001744`, `CALL derive_code` at `0x14000181c` | Confirmed |
| Empty-username handling | `-O2`'s explicit pre-check should be absent at `-O0` | Loop zeroes `v`/`i`, jumps straight to the bottom test; no separate pre-check — the loop condition alone handles it | Confirmed |
| Hash loop | Same 5-op formula | Identical ops, done in memory each iteration instead of registers; `AND 0xFFFF` explicit instead of a `MOVZX` | Confirmed |
| Type dispatch | `-O2` uses `CMOVNZ`; `-O0` should branch | A genuine compare tree (`CMP 2/JZ`, `CMP 2/JG`, `TEST/JZ`, `CMP 1/JZ`), no CMOV | Confirmed |
| "No adjustment" path | Exists at `-O0` for type outside 0–2; disappears at `-O2` after inlining | Confirmed — a path exists that returns `v` unchanged for any out-of-range type | Confirmed |
| Truncation point | Only the final 16-bit compare truncates, same in both builds | `derive_code`'s `uint16_t` return is the only mask beyond the loop; `main` does `CMP AX,DX` | Confirmed (see note below) |
| Table-call mechanism | Entry loaded into a stack local, then called | **Wrong** — the entry is loaded straight into a register and called immediately, no stack local | Wrong, corrected |
| Dispatch table order | `[0]=free,[1]=pro,[2]=admin` in both builds | Confirmed, same order, different physical layout | Confirmed |
| Cross-build behavior (30-case test suite) | `-O0` and `-O2` behave identically on all cases | `diff` of full test output: empty | Confirmed |
| Cross-build key test (18 derived keys) | All accepted by `debug.exe` | All 18 accepted, identical exit codes to `stripped.exe` | Confirmed |

**Note on the truncation point:** my mentor initially told me the two builds
truncated the ADMIN overflow at different points. Re-reading the `-O0`
disassembly showed this was wrong — `derive_code` never masks internally
beyond the loop's own `& 0xFFFF`; the ADMIN `+= 0x3333` is a plain 32-bit add
in both builds, and the only 16-bit truncation in either build happens at the
final comparison in `main`. I'm noting the correction because it's a good
example of not trusting a plausible-sounding claim — mine or anyone else's —
without checking the instructions.

---

## 5. Dynamic analysis (GDB)

Using `debug.exe` (built with `-g`), I set a breakpoint at the start of
`derive_code` and ran it against `"A"` with a FREE key:

```
(gdb) break derive_code
(gdb) run A FREE-4FB4
Thread 1 hit Breakpoint 5, derive_code (name=0x5ffe30 "A", type=0 '\000') at license.c:25
```

`type=0` confirms FREE was already resolved correctly by `parse_type` before
the call. Stepping to just before the mask instruction:

```
(gdb) break license.c:31
(gdb) continue
31          v &= 0xFFFF;
(gdb) print/x v
$3 = 0xf5ea5
```

`0xf5ea5 & 0xffff = 0x5ea5` — exactly the loop value I had predicted by hand
in Section 3, confirmed live in memory before I had looked at the source at
all.

Letting the function run to completion:

```
(gdb) finish
Run till exit from #0  derive_code (name=0x5ffe30 "A", type=0 '\000') at license.c:31
Value returned is $4 = 20404
```

`20404 = 0x4FB4` — the fully type-adjusted FREE code for `"A"`
(`0x5EA5 ^ 0x1111 = 0x4FB4`), matching the key the program had already
accepted in every prior test. Continuing execution confirmed the successful
path:

```
(gdb) continue
FREE features unlocked
[Inferior 1 (process ...) exited normally]
```

This gave me two independent, live confirmations of my static analysis: the
raw pre-mask loop value, and the fully adjusted return value, both matching
predictions made before I'd seen the source.

---

## 6. Keygen

I wrote `keygen.py` entirely from my reverse-engineering notes, with no
reference to `license.c`. It implements:

- the hash loop exactly as recovered in Section 3,
- the three type adjustments,
- a model of Windows 32-bit `strtoul` semantics (leading whitespace,
  optional sign, optional `0x`/`0X` prefix, overflow saturating to
  `ULONG_MAX`), built by re-deriving `strtoul`'s documented behavior rather
  than copying it from anywhere,
- front-end validation in the same order as the binary (arg count, username
  length, dash search, type prefix, code parse/range check, final compare).

**Hand predictions, made before running anything, for username `"A"`:**

```
loop value = 0x5EA5
FREE:  0x5EA5 ^ 0x1111 = 0x4FB4
PRO:   0x5EA5 ^ 0x2222 = 0x7C87
ADMIN: (0x5EA5 + 0x3333) & 0xFFFF = 0x91D8
```

All three were accepted by `stripped.exe` on the first try:

```
$ ./stripped.exe A FREE-4FB4   -> FREE features unlocked  (exit 0)
$ ./stripped.exe A PRO-7C87    -> PRO features unlocked    (exit 0)
$ ./stripped.exe A ADMIN-91D8  -> ADMIN features unlocked  (exit 0)
```

I then built a wrap-case test to exercise the ADMIN overflow boundary.
Searching short usernames, `"da"` produces a loop value of `0xFFB2`, which
pushes `0xFFB2 + 0x3333 = 0x132E5` past 16 bits:

```
masked:   0x132E5 & 0xFFFF = 0x32E5

$ ./stripped.exe da ADMIN-32E5   -> ADMIN features unlocked  (exit 0)
$ ./stripped.exe da ADMIN-132E5  -> invalid code             (exit 1, as expected —
                                     the unmasked 17-bit value fails the >0xFFFF check)
```

### Model vs. binary — automated test suite

I built `tests.sh`, a 30-case suite covering valid keys, hex-format variants
(leading zeros, `0x` prefix, mixed case, leading/trailing whitespace),
negative-number and overflow edge cases for `strtoul`, and rejection paths
(wrong code, bad prefix, unknown type, oversized username, missing
arguments). Running it against both `stripped.exe` and a Python model built
from the same `keygen.py` logic, after normalizing the binary's Windows
CRLF line endings, produced an **identical 30/30 match** — confirming my
model of the binary's behavior, across the full test list, independent of
the GUI/manual spot checks above.

The same 30-case suite, run against `debug.exe`, was also identical to
`stripped.exe`'s output — direct evidence that `-O0` and `-O2` are
behaviorally equivalent on every case tested (see Section 7 for how they
differ internally).

---

## 7. `-O0` vs `-O2`

| Aspect | `-O0` (`debug.exe`) | `-O2` (`stripped.exe`) |
|---|---|---|
| `derive_code` / `parse_type` | Separate functions, real `call` instructions | Fully inlined into `main` |
| Empty-username handling | Loop condition alone (jump straight to bottom test) | Explicit `name[0]==0` pre-check before a do-while |
| Hash accumulator | Lives in memory (`[RBP-...]`) every iteration | Kept in a register across iterations |
| 16-bit mask | Explicit `AND reg, 0xFFFF` | `MOVZX` of the low 16 bits |
| Type dispatch | Compare-and-branch tree (`CMP`/`JZ`/`JG`/`TEST`) lowering a `switch` with no `default` | Branchless `CMOVNZ` for the FREE/ADMIN choice |
| Out-of-range type | A real path exists that leaves `v` unchanged | Path removed entirely — after inlining, the compiler could prove `type` is always 0–2 |
| Table dispatch | Load entry into a register, `CALL reg`, no stack local | Same mechanism, register-based — my initial prediction of an intermediate stack local was wrong |
| Handler layout | Ascending source order, `0x1e` bytes apart, full stack frames | Reverse order, `0x10` bytes apart, minimal frames |
| `.rdata` layout | Handler strings → dispatch table → type-literal strings → error strings | Handler strings (reversed) → error strings → type-literal strings → dispatch table |
| File size | 141,595 bytes | 18,944 bytes (stripped) / 138,832 (unstripped `-O2`) |

The `.rdata` section reordering is the one item I didn't fully resolve: both
builds contain the exact same four blocks of literal data (handler-output
strings, the `"FREE"`/`"PRO"`/`"ADMIN"` comparator literals used by
`strncmp`, the usage/error strings, and the dispatch table itself) — nothing
is missing or duplicated — but I wasn't able to pin down exactly which
optimizer decision reorders them. I'm leaving this open rather than guessing.

### Size difference, measured exactly

I was curious why stripping took `optimized.exe` from 138,832 bytes down to
18,944 — far more than removing debug info alone would suggest. Parsing the
COFF header directly:

```python
import struct, sys
d = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]
ptr, n = struct.unpack_from('<II', d, pe + 8 + 4)
strtab = struct.unpack_from('<I', d, ptr + n * 18)[0] if ptr else 0
print(len(d), ptr, n, n * 18, strtab)
```

```
optimized.exe:  138832  99328  1837  33066  6438
debug.exe:      141595  101888 1847  33246  6461
stripped.exe:   18944   0      0     0      0
```

`optimized.exe`: 99,328 bytes of section data (0x200-aligned) + 33,066 bytes
of COFF symbol table (1,837 entries × 18 bytes) + 6,438 bytes of string
table = **138,832** — exact match. `stripped.exe` has no symbol table at
all (offset 0), which accounts for the bulk of the size drop; the rest is
the removed `.debug_*` DWARF sections, which I confirmed come from the MinGW
CRT startup code and not from `license.c` itself
(`objdump --dwarf=info optimized.exe | grep -c license.c` returns `0`).

---

## 8. Security observations

**1. Type-conversion from a single key.** The three license-type
adjustments are all reversible transforms of the *same* base hash value,
with no secret or independent mixing between tiers:

```
PRO  = FREE ^ 0x3333                    (the two XORs cancel against the shared base)
ADMIN = ((FREE ^ 0x1111) + 0x3333) & 0xFFFF
```

I wrote `derive_from_free.py`, which converts a single FREE key straight to
its PRO and ADMIN equivalents **without ever calling the hash loop** — it
only needs the three public constants. Tested against 6 usernames (including
the ADMIN overflow case), all 18 derived keys (FREE/PRO/ADMIN × 6 names) were
accepted by both `stripped.exe` and `debug.exe`. Anyone holding one valid
key of any tier for a given username can derive the other two tiers for the
same username, with no knowledge of the hash algorithm at all. More broadly:
since the scheme has no secret component beyond the algorithm itself (which
is visible in the binary), anyone with the executable can generate valid
keys for any username, for any tier — which the keygen in Section 6 already
demonstrates directly.

**2. `strtoul` negative-sign aliasing.** Windows `strtoul` accepts an
optional sign and computes `-N` as `(2^32 - N) mod 2^32`, then the program's
own range check (`code > 0xFFFF`) is applied *after* that negation. This
means every valid 16-bit code `C` has a second, unrelated-looking string
that validates identically:

```
C = 0x4FB4  →  2^32 - 0x4FB4 = 0xFFFFB04C

$ ./stripped.exe A FREE--FFFFB04C   -> FREE features unlocked  (exit 0)
```

predicted by hand before running, and confirmed.

**3. Hex-format ambiguity.** `strtoul` also accepts leading zeros, either
hex case, leading whitespace, and an optional `0x`/`0X` prefix, so several
differently-formatted key strings validate the same numeric code (confirmed
against the binary: `FREE-4FB4`, `FREE-4fb4`, `FREE-04FB4`, `FREE-0x4FB4`,
`FREE-00004fb4`, and `FREE-  4FB4` are all accepted for `"A"`). This is a
minor parser note rather than a real weakness of the scheme — it doesn't let
an attacker do anything #1 and #2 don't already allow — but it's worth
recording since it follows directly from reusing a general-purpose C library
function for domain-specific input parsing.

**Is the username-length check redundant with the `snprintf` bound?** No.
Once `strlen(argv[1]) > 31` passes, the `snprintf(name, 32, ...)` bound can
never actually truncate anything — so the buffer bound is pure defense in
depth. The `strlen` check is the one doing real work: without it, any two
usernames sharing the same first 31 characters would hash identically and
accept the same key, silently merging distinct usernames.

---

## 9. Dead ends and mistakes

Keeping these in because they're as much a part of the process as the
things that worked:

1. Mislabeled the `main` function's label onto the usage string instead of
   the function itself.
2. Guessed the struct was 35 bytes (a packed sum of field sizes) before
   checking actual alignment; it's 36, with a padding byte the compiler
   inserts for the `uint16_t`'s alignment.
3. Wrote the ADMIN type index as 3 in early notes; it's 2 (FREE=0, PRO=1,
   ADMIN=2).
4. An early draft of my keygen description claimed the license type doesn't
   affect the derived code — directly contradicted once I'd read the
   type-adjustment block.
5. My first Ghidra struct definition had the fields in the wrong order.
   Even though the total size (36) was already correct, the decompiler
   produced nonsense field accesses until I fixed the ordering.
6. Used Windows-style `.\binary.exe` path syntax in a WSL bash shell, which
   bash parses as a literal filename.
7. An early imports table had inconsistent/guessed DLL names before I went
   back and read the actual Symbol Tree.
8. Reused a shell variable (`$n`) left over from a previous test, producing
   confusing "invalid license" results for a key that was actually correct
   for a different username.
9. Windows CRLF line endings in a bash script (`tests.sh`) caused "required
   file not found" until stripped with `sed -i 's/\r$//'`.
10. A loop that piped derived keys to `stripped.exe` printed only one result
    per username instead of three — caused by the Windows binary consuming
    extra lines from a shared stdin pipe under WSL interop. Fixed with
    `< /dev/null`.
11. Wrote a `diff` command that compared a file against itself (via two
    identical `eval` loops reading the same script), producing a
    meaningless "empty diff" that proved nothing.
12. A real diff between binary and model output showed 30/30 lines as
    "different" — all of them turned out to be the Windows binary's
    trailing `\r`, not a real behavioral difference.
13. Pasted a mentor's illustrative example GDB output into a live GDB
    session as if it were commands to type, producing a string of
    "Undefined command" errors.
14. Two corrected mentor claims along the way: that the two builds truncate
    the ADMIN overflow at different points (they don't — see Section 4),
    and an early guess about *why* the `.rdata` section is laid out
    differently between builds (only partly right — see Section 7).

---

## 10. Limitations

I wrote the target program, so this isn't a "cold" reverse-engineering
exercise in the sense of analyzing unfamiliar code — I knew going in what
the hash loop and type adjustments were supposed to do. What I think this
project still demonstrates is the *method*: working from a stripped binary
with no symbols, forming testable hypotheses before checking them, catching
and correcting my own mistakes (the struct size and field order, the
dispatch table loading mechanism, the index mislabeling) using instruction-
level evidence rather than the decompiler's prose, and being willing to say
when something (the `.rdata` ordering) wasn't fully resolved rather than
papering over it.

The test coverage here (30 validation cases, 18 cross-tier derived keys) is
what I chose to exercise, not an exhaustive proof of the checker's behavior.

---

## Appendix A — `keygen.py`

```python
import sys
import re

CONSTANT = 0xD2A6
ULONG_MAX = 0xFFFFFFFF

LICENSE_TYPES = {"FREE": 0, "PRO": 1, "ADMIN": 2}


def derive_code(name, license_type):
    v = 0
    for char in name:
        v ^= ord(char)
        v ^= CONSTANT
        v *= 597
        v >>= 5
        v &= 0xFFFF

    if license_type == 0:
        v ^= 0x1111
    elif license_type == 1:
        v ^= 0x2222
    elif license_type == 2:
        v = (v + 0x3333) & 0xFFFF

    return v


def generate_key(name, license_name):
    code = derive_code(name, LICENSE_TYPES[license_name])
    return f"{license_name}-{code:04X}"


def parse_strtoul(hexcode):
    """Model Windows 32-bit strtoul(hexcode, &end, 16)."""
    match = re.fullmatch(
        r'[ \t\n\v\f\r]*([+-]?)(?:0[xX])?([0-9a-fA-F]+)',
        hexcode, flags=re.ASCII
    )
    if not match:
        raise ValueError("invalid code")

    sign, digits = match.groups()
    magnitude = int(digits, 16)

    if magnitude > ULONG_MAX:
        return ULONG_MAX
    if sign == "-":
        magnitude = (-magnitude) & ULONG_MAX
    return magnitude
```

(Full file, including the CLI front end and validation path, is in the
repository as `keygen.py`.)

## Appendix B — `derive_from_free.py`

```python
import sys

def generate_licenses(free_key):
    free_code = int(free_key.split("-", 1)[1], 16)
    pro_code = free_code ^ 0x3333
    admin_code = ((free_code ^ 0x1111) + 0x3333) & 0xFFFF
    return {"FREE": free_code, "PRO": pro_code, "ADMIN": admin_code}
```

This script never calls the hash loop — it only uses the three public
type-adjustment constants, demonstrating the type-conversion weakness from
Section 8 directly.
