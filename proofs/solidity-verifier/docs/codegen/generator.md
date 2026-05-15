# `src/codegen/generator.rs` Specification

## Responsibility

`generator.rs` is the top-level orchestrator for code generation. It owns the
public `SolidityGenerator` rendering API and coordinates all typed planning:

- verifier-shape validation;
- VK payload generation;
- proof layout and memory layout convergence;
- quotient identity planning;
- compact quotient VM construction;
- native callback and structured-loop generation;
- PCS computation generation;
- Askama template struct construction;
- proof evaluation counting;
- proof repacking.

The module should be read as the pipeline coordinator. Specialized arithmetic,
layout, PCS, and VM logic should stay in their dedicated modules.

## Source

Source module: `src/codegen/generator.rs`

Main consumers:

- downstream examples and tests that call `SolidityGenerator`;
- Solidity bench paths;
- proof repacking helpers.

## Construction

`SolidityGenerator::new(params, vk, num_instances, num_committed_instances)`

- Panic-on-error convenience wrapper around `try_new`.

`SolidityGenerator::try_new(...)`

- Rejects unsupported verifier shapes with `GeneratorError`.
- Requires at least one advice column.
- Validates the instance-column split.
- Rejects rotated instance queries.
- Builds `ConstraintSystemMeta` from the verifying key's constraint system.

Current supported instance shape:

- exactly one committed instance column;
- exactly one non-committed instance column.

Midfall verifier order places committed instance columns first. This lets the
Solidity verifier classify instance queries without a column-routing table.

`set_acc_encoding` / `try_set_acc_encoding`

- Enable or disable public accumulator pairing batch support.
- When enabled, the accumulator encoding must be a tail of the public input
  vector and must match supported BLS12-381 limb packing.

`set_num_committed_instances`

- Legacy setter that rebuilds metadata after validating the same supported
  instance-column shape.

## Public Render API

Embedded VK paths:

- `render_into`
- `render`
- `render_trace_into`
- `render_trace`
- `render_with_gas_checkpoints_into`
- `render_with_gas_checkpoints`

Separate VK paths:

- `render_separately_into`
- `render_separately`
- `render_trace_separately_into`
- `render_trace_separately`
- `render_with_gas_checkpoints_separately_into`
- `render_with_gas_checkpoints_separately`

External quotient evaluator paths:

- `render_quotient_evaluator_into`
- `render_quotient_evaluator`
- `render_trace_quotient_evaluator_into`
- `render_trace_quotient_evaluator`
- `render_separately_with_pinned_quotient_into`
- `render_separately_with_pinned_quotient`
- `render_trace_separately_with_pinned_quotient_into`
- `render_trace_separately_with_pinned_quotient`

Deprecated unpinned quotient render paths intentionally panic. External
quotient evaluators are correctness-critical and must be pinned by runtime
length and codehash.

## Proof Diagnostics

`proof_evaluation_counts`

- Computes exact field-evaluation counts for the Solidity proof layout.
- Distinguishes committed instance evals, locally computed instance evals,
  advice, fixed, simple selectors, permutation common evals, permutation
  product evals, lookup evals, trash evals, and dummy evals.
- Asserts that the sum matches `meta.num_evals`.

`quotient_identity_manifest`

- Returns a stable host-side manifest of all quotient numerator identities.
- Preserves source order: gates, permutation, lookup, trash.
- Records whether each identity targets the main numerator or a simple
  selector bucket.

## VK Generation

`generate_base_vk`

Builds the VK payload before compact quotient constants/program data:

- VK transcript digest;
- public instance count;
- domain exponent `k`;
- `n_inv`;
- `omega`;
- `omega_inv`;
- `omega_inv_to_l`;
- accumulator header fields;
- padded G1 generator;
- padded G2 generator;
- padded `-sG2`;
- fixed commitments;
- permutation commitments.

Header writing goes through `VkHeaderBuilder` so field widths, slots, and
overlaps are checked.

`generate_vk`

Adds compact quotient VM constants and program words to the VK payload. The
quotient program depends on memory addresses, while memory addresses depend on
final VK length. The method therefore reserves zero-filled quotient sections,
rebuilds the program against the candidate layout, and iterates until section
sizes converge.

Convergence behavior:

- starts with zero quotient constant/program words;
- repeats up to eight times;
- keeps the maximum observed section sizes;
- fills final sections with real constants and packed program words;
- asserts that typed `VkPayloadLayout` length matches rendered VK length.

If inline CSE or full structured-loop mode is enabled, no compact VM payload is
needed and the base VK layout is validated directly.

## Metadata, Data, and Memory Convergence

`meta_data_for_vk`

Builds `ConstraintSystemMeta`, `Data`, and `VerifierMemoryLayout` for a chosen
VK base pointer.

It handles the outer fewer-point-sets path in two passes:

1. Build raw data and run PCS dummy-query planning.
2. Increase `meta.num_evals` by the dummy count, rebuild memory/data, and
   allocate dummy eval words.

Then it computes the final number of PCS point sets and rebuilds memory once
more with that final metadata.

`meta_data_for_stable_static_layout`

Finds a stable `VK_MPTR`. The static low-memory working set may grow after
dummy query planning, so the chosen VK base is iterated until it equals the
planned low-memory size. Non-convergence after three passes is a codegen bug.

`memory_layout_for`

Fills derived memory configuration:

- transcript buffer words;
- number of public instances;
- PCS requirements;
- quotient temp/stack requirements;
- accumulator MSM terms.

Then delegates to `VerifierMemoryLayout::new`.

## Quotient Planning

`quotient_identity_parts`

- Splits identities into gate, permutation, lookup, and trash vectors.
- Preserves global identity order.
- Maps simple selector fixed columns into stable selector bucket indices.

`selector_fold_plan`

- Computes sparse gap exponents for selector buckets.
- A selector identity advances only its own bucket by the gap since the
  previous identity with that selector.
- Final tails align selector buckets with the same `y^(m - 1 - i)` powers as
  the global main Horner scan.

`quotient_program_plan`

Chooses representation for every identity:

- a small gate prefix may be direct Yul;
- selected heavy gates may be native identity callbacks;
- permutation and lookup families may be native callbacks;
- trash may be emitted as a structured tail;
- remaining identities become compact VM bytecode.

This is a representation choice only. It must preserve the identity stream and
fold target semantics.

`native_gate_indices`

- Builds candidate metrics for remaining gate identities.
- Estimates compact VM bytes/gas and native Yul bytes/gas.
- Solves a small deterministic knapsack to maximize estimated gas saved under
  count and byte budget.

`build_quotient_program_items`

- Lowers logical quotient program items into `QuotientProgramBuild`.
- Optionally builds a VM CSE state across all interpreted identity expressions.
- Emits native markers without interpreting their arithmetic.
- Finalizes into configured physical encoding.

## Direct, Structured, and Native Quotient Blocks

The module contains helpers for:

- direct quotient Yul blocks;
- CSE direct blocks;
- selector-run structured blocks;
- structured permutation loop blocks;
- structured lookup loop blocks;
- structured trash loop blocks;
- native callback scratch sizing;
- native permutation/lookup/identity/trash callback blocks.

All these blocks perform the same fold operations as the compact VM. They
exist to trade runtime gas, bytecode size, and compiler behavior.

## External Quotient Evaluator

`quotient_external_frame`

- Defines the memory frame copied from verifier to external quotient evaluator.
- The frame starts at `VK_MPTR`.
- It must include VK payload, user challenge slots, theta/common slots, and
  decoded proof evaluations.
- Output length is two words plus one word per simple selector bucket.

Template validation checks that required ranges are included and that selector
outputs do not overlap the copied frame.

Pinned external quotient paths pass expected runtime length and codehash into
the verifier template. The verifier rechecks those dependencies during proof
verification.

## Verifier Template Construction

`generate_verifier` is the final assembly point. It:

- generates or receives the VK;
- computes metadata, `Data`, and memory layout;
- builds quotient inline/VM/post-VM/native computations;
- computes PCS memory requirements and PCS computation blocks;
- computes proof and transcript layout;
- prepares user-phase metadata;
- computes VK and accumulator helper addresses;
- computes precompile gas caps;
- fills `Halo2Verifier`;
- calls `validate_layout`.

Trace and gas-checkpoint booleans are passed through as render options, not
protocol differences.

## Quotient Evaluator Template Construction

`generate_quotient_evaluator(trace)`

- Builds the standalone `Halo2QuotientEvaluator`.
- Uses the same metadata, memory layout, quotient program, and native callback
  blocks as the verifier.
- Validates that its copied frame and output frame are correct.

## Proof Repacking

`repack_compressed_proof(compressed)`

Transforms native `midnight_proofs` proof bytes into Solidity-facing proof
bytes:

- compressed G1 commitments (48 bytes) become EIP-2537 padded G1s (128 bytes);
- scalar proof elements are reversed from little-endian native encoding to
  big-endian EVM words;
- the walk is driven by `RepackedProofLayoutPlan`, itself derived from
  `ProofCalldataLayout`.

The repacker panics on:

- compressed proof length mismatch;
- malformed or non-decompressible G1;
- unconsumed proof bytes.

The EVM verifier expects callers to provide this repacked form. It does not
decompress every proof G1 on-chain.

## Invariants

- Generator construction validates the supported circuit/instance shape before
  rendering.
- VK payload length and section offsets must converge before rendering.
- `VK_MPTR` must converge after proof-shape planning.
- Compact VM payload generation must be deterministic for a fixed VK/proof
  shape.
- Rendered verifier structs must pass template layout validation.
- External quotient evaluators must be pinned by runtime length and codehash.
- All quotient representation modes must preserve global identity order and
  fold semantics.
- Proof repacking must derive from the same proof layout used by templates.

## Change Guidance

- Keep new public render APIs small. Prefer composing existing render modes.
- Add typed `GeneratorError` variants for unsupported shapes instead of
  panicking during `try_new`.
- If a new feature changes proof shape, update protocol, proof layout, memory,
  data binding, repacking, and evaluation counts together.
- If a new quotient optimization changes bytecode shape, update
  `quotient/mod.rs`, template opcode usage, VK layout convergence tests, and
  trace equivalence tests.

