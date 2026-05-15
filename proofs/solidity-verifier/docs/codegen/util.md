# `src/codegen/util.rs` Specification

## Responsibility

`util.rs` contains shared metadata, concrete data handles, pointer/value
renderers, formatting helpers, grouping helpers, and BLS12-381 encoding
utilities used by codegen modules.

The module is close to the generated Yul model. `Ptr`, `Word`, and `EcPoint`
render directly as calldata or memory expressions. `ConstraintSystemMeta` and
`Data` bind typed protocol planning to concrete verifier memory and proof
calldata locations.

## Source

Source module: `src/codegen/util.rs`

Main consumers:

- nearly every `src/codegen` module;
- tests that exercise rendering helpers and EIP-2537 encoders.

## Constraint System Metadata

`ConstraintSystemMeta`

This is a legacy-compatible mirror of `ProtocolPlan`. It keeps scalar fields
and tuple-based query lists used by older codegen modules while storing the
typed `protocol` plan as source of truth.

Important fields:

- `protocol`: typed `ProtocolPlan`.
- `num_fixeds`.
- `permutation_columns`.
- `permutation_chunk_len`.
- `num_lookups`.
- `lookup_chunks`.
- `num_trashcans`.
- `num_permutation_zs`.
- `num_quotients`.
- `advice_queries`, `fixed_queries`, `instance_queries`.
- `num_simple_selectors`.
- `simple_selector_cols`.
- `num_committed_instances`.
- `num_rotations`.
- `num_evals`.
- `num_dummy_evals`.
- `num_point_sets`.
- `num_user_advices`.
- `num_user_challenges`.
- `advice_indices`.
- `challenge_indices`.
- `rotation_last`.

`ConstraintSystemMeta::new(cs, nb_committed_instances)`

- Builds `ProtocolPlan::from_constraint_system`.
- Copies typed fields into legacy scalar fields.
- Initializes dummy eval and point-set counts to zero.

`validate_against_protocol`

- Revalidates the typed protocol plan.
- Checks commitment counts and eval counts against legacy scalar fields.

`proof_len`

- Builds a `ProofCalldataLayout` at offset zero using current eval and point
  set counts and returns its length.

`set_num_dummy_evals`

- Records dummy eval count.
- Increases `num_evals` so proof layout and decoded eval memory include dummy
  scalar slots.

`set_num_point_sets`

- Records final PCS point-set count after PCS planning.

## Data Binding

`Data`

Maps protocol-level values to concrete `Word` and `EcPoint` handles. It is the
lookup table used by evaluator, quotient, PCS, and template-generation code.

It contains:

- challenge and theta memory pointers;
- quotient commitment and `f_com` calldata pointers;
- VK fixed and permutation commitments;
- advice, committed-instance, permutation, lookup, and trash commitments;
- user challenge words;
- locally computed instance evaluation;
- committed instance evals;
- advice evals;
- fixed evals;
- permutation common evals;
- permutation product evals;
- lookup evals;
- trash evals;
- computed quotient commitment and expected opening scalar;
- commitment memory base;
- quotient limb calldata pointer;
- decoded eval memory base;
- dummy eval words.

`Data::new(meta, vk, proof_cptr, memory)`

Performs the concrete binding:

1. Determines VK fixed/permutation commitment bases after the VK constants.
2. Builds `ProofCalldataLayout` for the current proof shape.
3. Uses `memory.reversed_evals_mptr` as the source for scalar eval words,
   because the template pre-decodes proof scalars into memory.
4. Assigns proof commitment memory bases by category.
5. Builds commitment vectors/ranges using the EIP-2537 G1 stride.
6. Walks `meta.protocol.proof.evals` and assigns each eval to the right map or
   tuple slot.
7. Sets `computed_quotient_eval` to `QUOTIENT_EVAL_MPTR`.
8. Leaves dummy eval words empty until the second pass, if needed.

`set_dummy_eval_words(num_main_evals, n)`

- Allocates dummy eval `Word`s immediately after main evals in the decoded
  eval buffer.

## Pointer Model

`Location`

- `Calldata`;
- `Memory`;
- exposes the Yul load opcode.

`Value`

- `Integer(isize)`: concrete byte offset.
- `Identifier(&'static str, isize)`: symbolic Yul identifier with optional
  byte offset.

`Value` displays as:

- even-width hex literals for non-negative integers;
- `sub(0, hex)` for negative integers;
- `ident`, `add(ident, off)`, or `sub(ident, off)` for symbolic values.

Addition and subtraction on `Value` are in EVM words, not bytes.

`Ptr`

- Pair of `Location` and `Value`.
- Constructors:
  - `Ptr::memory(value)`;
  - `Ptr::calldata(value)`.
- Displays as the underlying pointer expression.
- Addition/subtraction are in EVM words and preserve location.

`Word`

- Wraps a `Ptr`.
- Displays as either `calldataload(ptr)` or `mload(ptr)`.
- `Word::range(base)` returns an infinite iterator of consecutive word
  handles.

`EcPoint`

- EIP-2537-padded G1 point handle rooted at a `Ptr`.
- Word order:
  1. `x_hi`;
  2. `x_lo`;
  3. `y_hi`;
  4. `y_lo`.
- `EcPoint::range(base)` steps by four words.

## Formatting Helpers

`copy_g1_point(dst_base, src)`

- Emits four `mstore` statements copying one padded G1.

`indent`

- Indents generated lines by N four-space levels.

`code_block`

- Wraps lines in a Yul block.
- Can render single-line packed blocks for loop headers.

`for_loop`

- Formats a Yul `for` loop from initialization, condition, advancement, and
  body line iterators.

`group_backward_adjacent_words`

- Groups words that walk backward by one word in the same location.

`group_backward_adjacent_ec_points`

- Groups G1 points that walk backward by one G1 stride in the same location.

Backward grouping is useful for copy loops and trace serialization that walk
already planned memory ranges.

## BLS12-381 Encoding Helpers

`g1_to_u256s`

- Converts a `G1Affine` into four EIP-2537 padded `U256` words.
- Identity maps to four zero words.
- Non-identity coordinates are read from little-endian midnight-curves
  representations, reversed to big-endian, and split into padded hi/lo words.

`g2_to_u256s`

- Converts a `G2Affine` into eight EIP-2537 padded `U256` words.
- Component order follows EIP-2537 and midnight-curves Fp2 convention:
  `x.c0`, `x.c1`, `y.c0`, `y.c1`.
- Identity maps to eight zero words.

`fe_to_u256`

- Converts a 32-byte little-endian prime-field representation into `U256`.
- Used for scalar field constants consumed by EVM arithmetic.

`to_u256_be_bytes`

- Converts integer-like values into one 32-byte big-endian EVM word.

## Invariants

- `ConstraintSystemMeta` must validate against its `ProtocolPlan`.
- `Data` must be built against the same metadata and memory layout used by the
  template.
- Pointer arithmetic is word-based.
- `Word::Display` chooses load opcode from `Location`.
- `EcPoint` always uses a four-word G1 stride.
- Scalar evals are memory-backed after pre-decoding unless explicitly modeled
  as calldata.
- EIP-2537 encoders return zero coordinates for identity points.
- BLS Fp coordinates are split into 16-byte high and 32-byte low pieces with
  leading EIP-2537 padding.

## Change Guidance

- Prefer adding typed fields to `ProtocolPlan` first, then mirroring them in
  `ConstraintSystemMeta` only when existing codegen still needs legacy access.
- Update `Data::new` whenever proof read order or memory layout changes.
- Avoid adding stringly typed pointer conventions outside `Ptr`, `Word`, and
  `EcPoint`.
- Keep encoding helpers aligned with EIP-2537 coordinate order and padding.

