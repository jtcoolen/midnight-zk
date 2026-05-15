# `src/codegen/config.rs` Specification

## Responsibility

`config.rs` reads environment variables that select experimental codegen
representations. These are generation-time knobs, not stable public API. They
allow local gas, bytecode-size, and compiler-behavior experiments without
changing call sites.

The options mostly affect quotient numerator reconstruction:

- whether a prefix of identities is emitted as direct Yul;
- whether the remaining identities use the compact quotient VM;
- whether selected gates or identity families become native callback blocks;
- which compact VM byte encoding is used;
- whether CSE and limb-specialized VM opcodes are enabled.

## Source

Source module: `src/codegen/config.rs`

Main consumers:

- `src/codegen/generator.rs`, for quotient planning and render-mode choices;
- `src/codegen/quotient/mod.rs`, for VM encoding and lowering behavior.

## `CodegenOptions`

`CodegenOptions::from_env` reads all supported variables and applies defaults.
The returned struct is crate-private and intentionally consumed immediately by
codegen helpers.

Fields:

- `hybrid_quotient_inline_identities`
  - Number of gate identities emitted directly before the VM program.
- `quotient_native_gates`
  - Maximum number of remaining gate identities that may become native
    callback markers.
- `quotient_native_gate_byte_budget`
  - Optional estimated byte budget for native callback gate selection.
- `quotient_encoding`
  - Physical compact VM encoding: byte stream or packed32.
- `quotient_inline_cse`
  - Enables memory-backed CSE for fully direct quotient Yul.
- `quotient_vm_cse`
  - Enables persistent VM temp slots for repeated subexpressions.
- `quotient_yul_helpers`
  - Lets direct Yul use local helper functions such as `q_add` / `q_mul`.
- `quotient_structured_loops`
  - Replaces broad identity families with structured Yul loops.
- `quotient_structured_tail`
  - Selects which suffix identities, if any, bypass the VM after the compact
    path.
- `quotient_native_permutation`
  - Allows the whole permutation identity family to become one native callback
    marker.
- `quotient_native_lookup`
  - Allows the whole lookup identity family to become one native callback
    marker.
- `quotient_limb_vm_ops`
  - Enables byte-oriented limb-specialized VM opcodes.
- `quotient_shape_profile`
  - Prints lowering counters to stderr for profiling.

## Environment Variables

`HALO2_SOLIDITY_HYBRID_QUOTIENT_INLINE_IDENTITIES`

- Type: unsigned integer.
- Default: `4`.
- Meaning: keep this many gate identities as direct Yul before the compact VM.
- `0` selects the smaller compile-stable fallback where no gate prefix is
  emitted inline.

`HALO2_SOLIDITY_QUOTIENT_NATIVE_GATES`

- Type: unsigned integer.
- Default: `4`.
- Meaning: maximum number of remaining gate identities that may become native
  callback markers.

`HALO2_SOLIDITY_QUOTIENT_NATIVE_GATE_BYTE_BUDGET`

- Type: optional unsigned integer.
- Default: unset.
- Meaning: override the estimated byte budget used by the native-gate
  knapsack. When unset, the generator derives a budget that preserves the old
  top-N native byte envelope.

`HALO2_SOLIDITY_QUOTIENT_ENCODING`

- Type: enum.
- Default: `bytes`.
- Accepted byte aliases: empty, `bytes`, `byte`, `varbytes`, `compact`.
- Accepted packed32 aliases: `3`, `option3`, `packed32`, `packed-32`, `u32`.
- Meaning: chooses the compact VM physical program representation.

`HALO2_SOLIDITY_QUOTIENT_CSE`

- Type: boolean.
- Default: `false`.
- True aliases: `1`, `true`, `on`, `yes`, `cse`.
- False aliases: empty, `0`, `false`, `off`, `no`.
- Meaning: enables direct-Yul CSE for inline quotient emission.

`HALO2_SOLIDITY_QUOTIENT_VM_CSE`

- Type: boolean.
- Default: `true`.
- True aliases: `1`, `true`, `on`, `yes`, `cse`.
- Meaning: allows the compact VM to use persistent temporary slots for repeated
  expression trees.

`HALO2_SOLIDITY_QUOTIENT_YUL_HELPERS`

- Type: boolean.
- Default: `false`.
- True aliases: `1`, `true`, `on`, `yes`, `helpers`.
- Meaning: lets direct Yul call local quotient arithmetic helpers instead of
  always emitting raw `addmod` / `mulmod`.

`HALO2_SOLIDITY_QUOTIENT_STRUCTURED_LOOPS`

- Type: boolean.
- Default: `false`.
- True aliases: `1`, `true`, `on`, `yes`, `loops`.
- Meaning: selects a larger structured-loop experiment for gate,
  permutation, lookup, and trash families.

`HALO2_SOLIDITY_QUOTIENT_STRUCTURED_TAIL`

- Type: enum-like boolean.
- Default: `trash`.
- Off aliases: empty, `0`, `false`, `off`, `no`.
- Trash aliases: `1`, `true`, `on`, `yes`, `tail`, `trash`.
- Meaning: selects whether the trash suffix is emitted as structured Yul after
  the VM program.

`HALO2_SOLIDITY_QUOTIENT_NATIVE_PERMUTATION`

- Type: boolean.
- Default: `true`.
- True aliases include `native`.
- Meaning: permits a native permutation-family callback marker in the VM
  stream.

`HALO2_SOLIDITY_QUOTIENT_NATIVE_LOOKUP`

- Type: boolean.
- Default: `true`.
- True aliases include `native`.
- Meaning: permits a native lookup-family callback marker in the VM stream.

`HALO2_SOLIDITY_QUOTIENT_LIMB_VM_OPS`

- Type: boolean.
- Default: `true` only when `HALO2_SOLIDITY_QUOTIENT_ENCODING=bytes`;
  otherwise default is `false`.
- True aliases include `limb`, `limbs`.
- Meaning: permits limb-aware byte-only VM opcodes such as `LIN7`,
  `BILIN7_ROW`, `BILIN7_PAIRWISE`, `MODARITH7`, and `POW5`.

`HALO2_SOLIDITY_QUOTIENT_SHAPE_PROFILE`

- Type: boolean.
- Default: `false`.
- True aliases include `profile`.
- Meaning: prints shape-recognition and native-gate-selection counters to
  stderr during generation.

## Parser Behavior

Unsigned integer parsers are permissive:

- missing values return defaults;
- unparsable values also return defaults for `parse_usize_env`;
- optional values return `None` when missing or unparsable.

Boolean and enum parsers are strict once a variable is present:

- known true/false aliases are accepted;
- unknown values panic with a message naming the variable and expected values.

This split is deliberate. Numeric tuning values can be edited while profiling
without breaking normal generation, but typos in representation-selecting
booleans should fail loudly.

## Invariants

- `quotient_limb_vm_ops` defaults to enabled only for byte encoding. Packed32
  cannot represent byte-only limb opcodes.
- Structured-loop, CSE, native-callback, and VM encoding options are
  representation choices. They must not alter proof semantics or transcript
  order.
- Options are read at generation time, so identical source code can render
  different verifier bytecode under different environments. Reproducible build
  scripts should set or clear these variables explicitly.

## Change Guidance

- Add new variables here first, then thread the parsed field through a helper
  in `generator.rs` or `quotient/mod.rs`.
- Document accepted aliases and defaults in this file and in any user-facing
  reproducibility docs.
- Avoid making experimental options part of the public `SolidityGenerator`
  API unless multiple downstream callers need stable programmatic control.

