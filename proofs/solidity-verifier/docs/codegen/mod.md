# `src/codegen/mod.rs` Specification

## Responsibility

`mod.rs` is the public facade for the codegen subsystem. It wires submodules
together and exposes the API surface that examples, benches, and tests use:

- `SolidityGenerator`;
- public accumulator encoding configuration;
- quotient identity manifest types;
- generator error types;
- proof evaluation count reporting;
- proof calldata encoding helper.

It also contains broad integration/static tests that assert generated Solidity
properties across modules.

## Source

Source module: `src/codegen/mod.rs`

Submodules:

- `artifact`
- `config`
- `evaluator`
- `generator`
- `layout`
- `memory`
- `pcs`
- `proof_layout`
- `protocol`
- `quotient`
- `template`
- `util`

## Public Generator Type

`SolidityGenerator<'a>`

The facade struct stores:

- KZG params;
- Midfall verifying key;
- total public instance count;
- number of committed instance columns;
- optional accumulator encoding;
- `ConstraintSystemMeta`.

Its methods are implemented in `generator.rs`.

## Accumulator Encoding

`AccumulatorEncoding`

Configures how a public IVC/wrap accumulator is encoded in the public instance
vector.

Important fields:

- `offset`: start index in the public input vector;
- `num_limbs`: number of limbs per BLS base-field coordinate;
- `num_limb_bits`: limb radix bits;
- `kind`: encoding variant.

`AccumulatorEncodingKind`

- Point pair with carried scalar tail.
- Fully collapsed point pair without carried scalars.

Constructors:

- `AccumulatorEncoding::new(offset, num_limbs, num_limb_bits)`;
- `AccumulatorEncoding::point_pair(offset, num_limbs, num_limb_bits)`.

Internal helpers:

- coordinate word count;
- point-pair word count;
- whether carried scalars are present;
- fixed payload word count;
- fully collapsed public input word count;
- fixed scalar count for accumulator MSM;
- schema validation against `num_instances`.

Validation ensures:

- the accumulator payload fits in public inputs;
- supported limb packing is used;
- carried scalar/fixed scalar tails are consistent with total public input
  length;
- dead or impossible configurations are rejected before rendering.

## Quotient Identity Manifest

`QuotientIdentityManifest`

- Stable host-side report of quotient identity ordering and targets.

`QuotientIdentityManifestEntry`

- global index;
- source metadata;
- target metadata.

`QuotientIdentitySource`

- gate source, including gate/constraint indexes and names;
- permutation identity index;
- lookup identity index and lookup/chunk metadata;
- trash source.

`QuotientIdentityManifestTarget`

- main numerator;
- selector bucket, including selector index and fixed column.

The manifest is diagnostic. It helps compare Rust and Solidity quotient
traces and inspect how gate identities map to selector buckets.

## Errors

`GeneratorError`

Typed construction/configuration errors, including:

- no advice columns;
- unsupported committed/non-committed instance-column shape;
- rotated instance queries;
- invalid accumulator layout;
- accumulator payload not fitting public inputs;
- dead accumulator configuration.

`Display` implementations are written for user-facing setup/debug messages.

## Proof Evaluation Counts

`ProofEvaluationCounts`

Breaks down scalar evaluations in the Solidity proof:

- committed instance proof evals;
- locally computed instance evals;
- advice evals;
- fixed evals;
- simple selector fixed columns omitted from proof;
- permutation common evals;
- permutation product evals and set count;
- lookup multiplicity/helper/accumulator evals;
- trash evals;
- dummy evals.

Methods:

- `proof_main_total`;
- `proof_total`;
- `instance_total_for_identities`;
- `permutation_total`;
- `lookup_total`.

These counts are used in bench diagnostics and generated-contract sanity
checks.

## Calldata Encoding Helper

`encode_calldata_bls_padded`

Builds the ABI calldata for `verifyProof(bytes,uint256[])` using the
Solidity-facing proof bytes and public instances.

The helper is intentionally separate from proof repacking:

- proof repacking converts native proof bytes into Solidity proof bytes;
- ABI encoding wraps those bytes plus public instances into the function call.

## Integration Tests

`mod.rs` contains many cross-module tests. They enforce properties such as:

- external quotient frame coverage;
- compact quotient defaults;
- quotient forward/reverse `y` fold equivalence;
- selector gap fold equivalence;
- quotient identity manifest ordering;
- limb recognizer correctness;
- transcript buffer bounds;
- bounded EIP-2537 gas literals;
- failed paths not entering EC precompiles;
- constructor precompile smoke tests;
- pinned dependency checks during verification;
- external VK runtime prefix;
- accumulator schema and canonical decoding checks;
- ABI head validation;
- trace hook coverage;
- quotient VM opcode/token table consistency with templates;
- quotient VM safety validator behavior;
- generated pragma requirements;
- production verifier `view` behavior;
- gas checkpoints being debug-only paths;
- memory safety around Solidity reserved slots;
- expression lowering matching VM evaluation.

These tests make `mod.rs` a useful audit index even though production logic is
mostly in submodules.

## Invariants

- The facade API should remain small and stable.
- Unsupported verifier shapes should surface as `GeneratorError` when using
  `try_new` / `try_set_acc_encoding`.
- Accumulator configuration must be validated before rendering.
- Public diagnostics should be derived from the same metadata used for codegen.
- Integration tests should cover cross-module assumptions that no single module
  can validate alone.

## Change Guidance

- Add new public configuration only when it is needed by downstream callers.
  Experimental tuning should stay in `config.rs`.
- Add typed error variants for user-controlled invalid input.
- Keep proof count and manifest APIs read-only diagnostics.
- When adding a new module, add it here and add a spec file in `docs/codegen`.

