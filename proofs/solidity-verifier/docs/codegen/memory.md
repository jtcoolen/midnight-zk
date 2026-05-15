# `src/codegen/memory.rs` Specification

## Responsibility

`memory.rs` plans and validates absolute EVM memory addresses used by the
generated verifier. The Solidity/Yul templates do not use Solidity's
free-memory pointer for verifier state. Instead they use fixed addresses for
compact code, cheap precompile frames, and compatibility with the standalone
quotient evaluator.

The cost of absolute memory is that safety must be proven at codegen time.
`VerifierMemoryLayout` is that proof artifact: it names every memory range,
assigns a lifetime, and rejects illegal live overlaps.

## Source

Source module: `src/codegen/memory.rs`

Main consumers:

- `src/codegen/generator.rs`, for layout construction;
- `src/codegen/template.rs`, for rendering named memory constants and layout
  validation;
- `src/codegen/util.rs`, for concrete `Data` handles;
- `src/codegen/pcs.rs`, for PCS scratch requirements.

## Memory Lifetimes

`MemoryPhase`

Names phase-bounded scratch uses:

- VK constructor payload;
- constructor EIP-2537 smoke tests;
- transcript buffer;
- legacy decompression scratch;
- scalar inversion;
- Lagrange batch inversion;
- quotient VM;
- PCS fixed windows;
- PCS q-eval source table;
- PCS trace q-com materialization;
- PCS final MSM;
- PCS pairing helpers;
- accumulator MSM;
- accumulator pairing-batch frame;
- final KZG pairing frame;
- verifier return;
- quotient evaluator return.

`MemoryLifetime`

- `Permanent`: range can be read after it is written and must never overlap
  another live range.
- `Phase(MemoryPhase)`: range is live only in that phase and may overlap ranges
  in different phases.

Two lifetimes intersect when:

- either is permanent;
- both are the same phase.

## Memory Regions and Maps

`MemoryRegion`

- `name`: stable name used in validation errors;
- `start`: absolute byte offset;
- `len`: byte length;
- `lifetime`: permanent or phase-scoped.

`MemoryMap::validate`

Checks:

- no non-empty region starts inside Solidity-reserved memory `[0x00, 0x80)`;
- region starts are word-aligned;
- region lengths are word-aligned;
- overlapping non-empty regions have disjoint lifetimes.

This validator is intentionally conservative. Byte-granular packing is not
allowed because generated Yul uses word-granular `mload`, `mstore`, and
precompile input frames.

## Allocation Helpers

`MemoryArena`

- `alloc_fixed`: register an explicit address.
- `alloc_after`: register immediately after an anchor range, rounded up to the
  next word.
- `alloc_phase_scratch`: register fixed phase-scoped scratch.
- `scratch_allocator(base)`: create a phase-aware allocator rooted at `base`.

`ScratchAllocator`

- Maintains an independent cursor per `MemoryPhase`.
- Allocations in different phases reuse the same base.
- Allocations in the same phase advance sequentially.

This models intentional scratch aliasing without hiding it from validation.

## Theta Window Layout

`ThetaWindowLayout::compatibility`

Reconstructs historical fixed offsets rooted at `THETA_MPTR`:

- rotation point window;
- `x1` powers window;
- `q_com` window;
- `q_eval_set` window;
- q-eval calldata pointer word;
- G1 identity;
- decoded evals start.

Debug assertions tie these derived offsets to `layout::theta_window` constants.

The first theta-rooted slots are defined in `layout.rs` by `ThetaSlot`.
`memory.rs` turns them into concrete `Ptr` values after it chooses
`theta_start`.

## Requirement Types

`FinalMsmShape`

- `terms`: number of `(G1, scalar)` pairs.
- `input_bytes`: precompile input length.

`PcsMemoryRequirements`

- words needed for rotation points;
- words needed for `x1` powers;
- words for legacy q-com window;
- words for `q_eval_set`;
- words for rolled q-eval source table;
- trace q-com MSM shape;
- production final PCS MSM shape.

These requirements come from `pcs.rs` and are validated against fixed windows.

`VerifierMemoryLayoutConfig`

Carries derived sizing inputs into `VerifierMemoryLayout::new`:

- transcript words;
- PCS requirements;
- quotient temp words;
- quotient stack words;
- quotient CSE temp/state words;
- accumulator MSM term count;
- public instance count.

## Verifier Memory Layout

`VerifierMemoryLayout::new(meta, vk, vk_mptr, config)` registers all generated
verifier ranges. Important regions include:

- low-memory constructor smoke scratch;
- low-memory transcript buffer;
- low-memory legacy decompression scratch;
- low-memory PCS pairing scratch;
- verifier return word;
- standalone quotient evaluator return frame;
- final KZG pairing frame;
- VK payload at `vk_mptr`;
- scalar inversion scratch before `VK_MPTR`;
- user challenge slots after VK;
- theta-rooted scalar/G1 slots after challenges;
- fixed PCS windows rooted at theta;
- decoded proof evaluation buffer;
- decompressed proof commitment buffer;
- selector accumulator scratch;
- Lagrange batch inversion scratch;
- quotient temps and stack;
- PCS q-eval source table;
- trace q-com MSM scratch;
- production PCS final MSM scratch;
- public accumulator MSM scratch;
- accumulator pairing-batch low-memory frame;
- trace logging scratch word.

The commitment memory is laid out by category:

1. advice commitments;
2. lookup multiplicity commitments;
3. permutation product commitments;
4. lookup helper commitments;
5. lookup accumulator commitments;
6. trash commitments;
7. quotient limb commitments.

Every commitment occupies one padded G1 (`G1_BYTES`).

## Accumulator Scratch

The public accumulator MSM scratch base is:

- after decompressed proof commitments;
- at least `ACC_MSM_MIN_SCRATCH_BYTES`;
- word-aligned.

This preserves historical addresses for smaller circuits while allowing large
proof shapes to push the accumulator table above permanent verifier data.

The accumulator pairing-batch frame remains fixed at the low-memory pointer
defined by `layout::accumulator`.

## Trace Scratch

Trace logging can occur between long-lived reads. The one-word
`trace_u256_log_word` is therefore placed after every registered permanent and
scratch region instead of borrowing phase-scoped memory. It is permanent so a
future trace insertion cannot accidentally clobber live verifier state.

## Validation

`VerifierMemoryLayout::validate`

Checks:

- fixed low-memory pointers match expected constants;
- scalar inversion scratch is exactly `VK_MPTR - MODEXP_SCRATCH_BYTES`;
- PCS requirements fit historical fixed theta windows;
- the underlying `MemoryMap` passes reserved-memory, alignment, and overlap
  checks.

`VkConstructorMemoryLayout`

- Plans constructor memory for returning the VK runtime.
- Rounds unaligned prefixed runtime length up to a word boundary.
- Registers constructor payload/runtime ranges for validation.

## Count Helpers

`commitment_g1_count(meta)`

Returns the number of proof commitment G1s materialized in memory:

- advice;
- lookup multiplicities;
- permutation products;
- lookup helpers;
- lookup accumulators;
- trash;
- quotient limbs.

`batch_invert_scratch_bytes(meta, num_instances)`

Computes scratch for batch inversion over public Lagrange denominators,
negative-row denominators, and `x_n - 1`, plus an overlaid modexp frame.

## Invariants

- No generated verifier region may use Solidity-reserved memory.
- All ranges are word-aligned.
- Permanent ranges never overlap any live range.
- Phase scratch may overlap only when phases differ.
- Fixed low-memory helper addresses remain compatibility anchors.
- PCS fixed windows must fit the planned circuit shape.
- `VK_MPTR`, challenge slots, theta slots, decoded evals, commitments, and
  permanent helper slots are live together and must be disjoint.
- External quotient evaluator memory must be planned from the same layout as
  the main verifier.

## Change Guidance

- Add a named `MemoryPhase` before reusing scratch for a new execution stage.
- Register every new template memory range in this module before rendering it.
- Prefer explicit fixed regions for protocol/precompile-required addresses and
  `alloc_after` for derived permanent ranges.
- When a region intentionally aliases another, prove that with distinct phases.
- Update `docs/MEMORY_LAYOUT.md` if user-facing offsets change.

