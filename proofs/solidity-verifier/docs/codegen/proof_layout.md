# `src/codegen/proof_layout.rs` Specification

## Responsibility

`proof_layout.rs` maps the typed protocol plan into exact byte ranges inside
the Solidity-facing `proof` byte payload. It also derives conservative
transcript-buffer bounds from that layout.

The generated Solidity verifier consumes a repacked proof:

- G1 commitments are EIP-2537 padded 128-byte points;
- scalar field elements are canonical big-endian 32-byte EVM words;
- the ordering matches the Midfall verifier transcript and PCS query plan.

This module is the shared source of truth for:

- proof-reading loops in the template;
- `Data` handles for calldata/memory locations;
- off-chain proof repacking;
- layout validation tests.

## Source

Source module: `src/codegen/proof_layout.rs`

Main consumers:

- `src/codegen/generator.rs`;
- `src/codegen/util.rs` (`Data::new`);
- `src/codegen/template.rs` layout validation;
- `src/codegen/quotient/mod.rs` proof repacking plan.

## Proof Sections

`ProofSection` describes one homogeneous byte range:

- `start`: byte offset in verifier calldata;
- `item_count`: number of items;
- `item_bytes`: byte width of each item;
- `byte_len`: total section length;
- `end()`: exclusive end byte.

Sections are homogeneous because proof groups are either G1 commitments
(`G1_BYTES`) or scalar words (`WORD_BYTES`).

`ProofLookupCommitmentsLayout` groups lookup-specific G1 sections:

- `lookup`: lookup argument index;
- `helpers`: one section for chunk helper commitments;
- `accumulator`: one section for the LogUp accumulator commitment.

## Complete Proof Layout

`ProofCalldataLayout::from_protocol(protocol, proof_cptr, num_evals,
num_point_sets)` replays the verifier proof-read order and advances a byte
cursor through each section.

The section order is:

1. advice commitments grouped by user phase;
2. lookup multiplicity commitments;
3. permutation product commitments;
4. for each lookup: helper commitments, then one accumulator commitment;
5. trashcan commitments;
6. quotient limb commitments;
7. main scalar evaluation block;
8. KZG `f_com`;
9. KZG point-set evaluation scalars (`q_evals`);
10. KZG proof commitment `pi`.

The layout also records important cursors:

- `quotient_comm_cptr`: start of quotient commitments;
- `eval_cptr`: start of main scalar evaluations;
- `w_cptr`: start of `f_com`;
- `q_eval_cptr`: start of KZG point-set scalar evaluations;
- `proof_end`: exclusive end of proof payload;
- `proof_len`: proof payload length.

`num_evals` and `num_point_sets` are supplied by later planning passes because
they may include feature-dependent dummy evaluations and PCS point-set counts.
Keeping those inputs explicit prevents proof layout from depending directly on
PCS internals.

## Count Helpers

`non_quotient_g1_count`

- Counts proof G1 commitments before quotient limbs.
- Includes advice, lookup multiplicity, permutation products, lookup helpers,
  lookup accumulators, and trash.

`commitment_g1_count`

- Counts all transcript-bound proof commitments, including quotient limbs.

`total_g1_count`

- Counts proof commitments plus `f_com` and `pi`.

`commitment_read_groups`

- Returns group sizes in exact read/repack order.
- Omits zero-sized optional groups, except quotient limbs are always included
  as the final commitment group.
- Used by proof repacking to walk compressed G1 commitments in the same order
  that the Solidity verifier expects padded G1s.

## Transcript Buffer Layout

`TranscriptBufferLayout::from_proof_layout(proof, num_instances)` derives a
conservative memory buffer size for streaming transcript absorbs.

It computes:

- `initial_run_bytes`: longest run before the first challenge squeeze,
  including VK digest, G1 base, instance words, phase-one advice commitments,
  and cushion;
- `eval_run_bytes`: quotient commitments, scalar evaluations, q-evals, and
  cushion;
- `total_run_bytes`: broad commitment/scalar absorb run bound;
- `words`: required EVM words above `TRANSCRIPT_BUFFER_START`.

These bounds are not protocol semantics. They are memory planning guardrails so
the template can use a fixed low-memory transcript buffer without overlapping
later verifier state.

## Invariants

- Every section is contiguous with the previous section.
- All G1 sections use `G1_BYTES`; all scalar sections use `WORD_BYTES`.
- `proof_len = proof_end - proof_cptr`.
- Commitment group sizes match `ProtocolPlan::commitment_read_groups`.
- `num_evals` must include dummy evals when the outer fewer-point-sets path is
  active.
- `num_point_sets` must match the final PCS intermediate-set plan.
- `proof_end` is the byte offset where the ABI-encoded public instances array
  length word begins.

## Change Guidance

- Any change to proof order must first be reflected in `protocol.rs`, then in
  this layout, then in templates and repacking tests.
- Do not let templates recompute section starts by duplicating cursor
  arithmetic.
- When adding a new proof section, add a `ProofSection` field and update
  `commitment_read_groups` if it contains G1 commitments.
- Update `Data::new` so logical reads point at the new section correctly.

## Tests

The module tests:

- legacy offset compatibility;
- lookup helper/accumulator grouping;
- zero-lookup and zero-trash shapes;
- transcript buffer conservative bounds.

