# Dual-socket MMIOH correction

**Status: corrected dual-socket boot confirmed by the user** on the X9DRG-QF:
2x E5-2620 v2, both CPUs detected, all installed memory detected, Above 4G
Decoding enabled, and MI210 visible in Linux. This is a user hardware report;
no fresh Linux BAR-size/ROCm logs or post-flash chip dump accompany it.

The earlier 8 TiB value was verified only with one installed CPU. A report of
no POST with two matching E5-2620 v2 CPUs, while one CPU works with all four
64 GB DIMMs, prompted inspection of the multi-CPU allocation loop. This is a
credible firmware explanation. The user subsequently reported successful boot
with both CPUs after the correction, consistent with the allocation diagnosis.

## What was wrong

The patched immediate is a size **PER CPU**, not a system-wide total that the
firmware divides among CPUs. Starting at the default 56 TiB base, the resource
allocator assigns consecutive windows of the full requested size:

```
mask = (size_gib * GiB) - 1
limit[primary_cpu] = base + mask
next_base = limit[primary_cpu] + 1
for each additional active CPU:
    base[cpu] = next_base
    limit[cpu] = next_base + mask
    next_base = limit[cpu] + 1
```

At 46-bit physical addressing the exclusive system ceiling is 64 TiB:

| per-CPU setting | CPU1 | CPU2 | result |
|---|---|---|---|
| stock 1 TiB | [56,57) TiB | [57,58) TiB | within bounds |
| old 8 TiB | [56,64) TiB | **[64,72) TiB** | invalid with two CPUs |
| corrected 4 TiB | [56,60) TiB | [60,64) TiB | both within bounds |

The old patcher and verifier checked only `base + size`. They must check
`base + maximum_installed_cpus * size <= 2^46`. The corrected default is
`0x1000` GiB = 4 TiB per CPU, an 8 TiB total budget for two CPUs. With only one
installed CPU it still allocates just 4 TiB; it does not grow dynamically.
A 64 GiB BAR occupies 1/64 of one 4 TiB window. Dual-socket boot and MI210
visibility in Linux are now reported working; the exact BAR assignment and
ROCm operation were not independently re-measured in this test.

## Measured disassembly evidence

All addresses below are raw file offsets in `X9DRGQF8.921`. They are in the
uncompressed `IvtQpiandMrcInit` PEIM; the corresponding physical addresses are
file offsets plus `0xFF000000`.

* `0xE301D7..0xE301F2`: truncate the size to 16 bits, multiply by 1 GiB via
  `0xE6DC16`, subtract one via `0xE6DD06`; save the 64-bit mask.
* `0xE30300..0xE30357`: assign the primary CPU's base/limit, then add one to
  establish the next window's base.
* `0xE3036C..0xE304BA`: iterate four possible CPU records, skipping the primary
  and normally absent CPUs. Resource-record stride is `0x5A`.
* `0xE30474..0xE304A5`: store another CPU's base, add the **same full mask** via
  `0xE6DCBE`, store the limit, then add one via `0xE6DCE3` and retain the next base.
* The helpers are actual 64-bit addition: `0xE6DCD0` is `add eax,ecx; adc ebx,edx`;
  `0xE6DCF2` is `add eax,ecx; adc ebx,0`.
* Debug strings at `0xE77E30` / `0xE77DF4` identify these records as
  `CPU%u ... MMIOH: ...` under `CPU Resource Allocation`.

No extra CPU-count patch, code cave, or branch alteration is necessary for the
fixed 4 TiB setting: the original loop already assigns it to each active CPU.

## Correct an existing image without changing anything else

```bash
python patch_mmioh.py bin/X9DRGQF8.rebar.bin --retune -o bin/X9DRGQF8.rebar-dual4t.bin
python verify_image.py bin/X9DRGQF8.921 bin/X9DRGQF8.rebar-dual4t.bin
```

The output must not exist. Original input files are never overwritten. Both local
candidates differ from their respective 8 TiB bases in **exactly two bytes**:

```
0xE301A0  20 -> 10   mov edx,0x2000 -> mov edx,0x1000 (GiB PER CPU)
0xE26011  F4 -> 04   MRC FFS file-data checksum
```

The FFS header checksum remains `0x5A`. NVMe, logo, ECAM patch, volume layout,
all other MRC/QPI instructions, descriptor, ME and boot block are unchanged.

Corrected local image SHA-256 values:

```
X9DRGQF8.rebar-dual4t.bin
  de41c5eb0f94209a2e1bccc8365dbb57ca435a929575c7291927081dad361169
```

Fresh builds with `patch_bios.py` or `patch_mmioh.py` now default to 4 TiB per CPU
and a two-CPU budget. An 8 TiB per-CPU request is refused unless the user explicitly
passes **`--sockets 1 --size 0x2000`**. That flag validates a declared topology;
it does not disable the second socket or detect installed hardware. Such an
image must never be used after adding CPU2.

The normal verifier and the flasher's `--structure-only` mode both
check every declared CPU window. They default to two CPUs and **reject the old
8 TiB image even if all FFS checksums close**. For auditing a deliberately
single-CPU image, use `verify_image.py --sockets 1 ...`; `flash.sh` accepts
`SOCKETS=1` only for that same single-CPU case. Verifier process failures are also
hard refusals in the flasher, rather than being accepted for lacking an error
keyword.

## Confirmed result and future hardware tests

The user reports that the corrected system boots, both CPUs/all installed memory
are detected, Above 4G Decoding is ON, and the MI210 is visible in Linux. Do not
extend that report to direct NVMe boot, exact GPU BAR size, or ROCm operation
without the corresponding test/logs.


Keep the known-good single-CPU boot path and backup/programmer recovery. Use the
corrected variant matching the image already installed to avoid changing NVMe
or logo at the same time. Follow [FLASHING.md](FLASHING.md), main BIOS region
only. No flash is performed by any build or verification command above.

After flashing, power down, unplug AC, and install/test both CPUs with the
manual's A1/B1 + E1/F1 population and correct power connections. Allow memory
training time; record the last POST code and IPMI events. If it still does not
POST, do not assume the allocation correction proves the rest of the dual-socket
initialization path: a stock-MRC/stock-BIOS comparison is then required.
