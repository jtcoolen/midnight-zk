# `src/codegen/layout.rs` Specification

## Responsibility

`layout.rs` is the single home for numeric facts shared by the generated
verifier, the VK contract, the quotient evaluator, the proof repacker, memory
planning, and tests. Most constants are compatibility anchors. A raw literal in
template or generator code should usually be replaced by a named value from
this module.

The module covers:

- EVM word and Solidity reserved-memory constants;
- BLS12-381 / EIP-2537 encoding sizes;
- EIP-198 modexp and EIP-2537 precompile addresses and gas formulas;
- public accumulator limb and pairing-batch constants;
- quotient limb shape constants;
- transcript buffer heuristics;
- ABI offsets for `verifyProof(bytes,uint256[])`;
- verifying-key header schema and checked builder;
- historical theta-rooted verifier slots and PCS windows;
- trace topic namespaces.

## Source

Source module: `src/codegen/layout.rs`

Main consumers:

- all `src/codegen` modules;
- Solidity templates through `TemplateConstants`;
- tests that assert layout stability.

## Word and Memory Basics

`WORD_BYTES = 0x20`.

Fr scalars are one EVM word. BLS12-381 G1 and G2 points are represented using
EIP-2537 padded base-field coordinates:

- `FR_WORDS = 1`
- `G1_WORDS = 4`
- `G2_WORDS = 8`
- `FR_BYTES = 32`
- `G1_BYTES = 128`
- `G2_BYTES = 256`

Solidity reserved memory:

- scratch space: `[0x00, 0x40)`;
- free-memory pointer slot: `0x40`;
- zero slot: `0x60`;
- first allocatable byte: `0x80`.

Generated code uses absolute Yul memory addresses and must not allocate below
`SOLIDITY_ALLOCATABLE_MEMORY_START`.

## Precompile Constants

`layout::precompile` contains addresses and gas formulas:

- `MODEXP_ADDRESS = 0x05`
- `G1ADD_ADDRESS = 0x0b`
- `G1MSM_ADDRESS = 0x0c`
- `PAIRING_ADDRESS = 0x0f`

Deployment smoke-test gas caps are separate from production operation gas caps:

- `G1ADD_GAS_CAP`
- `G1MSM_SMOKE_GAS_CAP`
- `PAIRING_SMOKE_GAS_CAP`

For production G1MSM calls, `g1msm_gas_cap(input_len)` uses the EIP-2537
discount table and emits a literal cap specialized to the static input length.
For pairing calls, `pairing_gas_cap(input_len)` uses base plus per-pair cost.

The generated verifier assumes Prague/EIP-2537 semantics:

- G1ADD at `0x0b`;
- G1MSM at `0x0c`;
- pairing at `0x0f`;
- 64-byte padded Fp coordinate words with top 16 bytes zero and value less
  than BLS12-381 base field modulus;
- subgroup and infinity semantics implemented by the precompiles.

## Modexp Frame

`layout::modexp_frame` describes the EIP-198 frame used by scalar inversion
and decompression helpers:

- three 32-byte length words;
- 32-byte base;
- 32-byte exponent;
- 32-byte modulus.

The code also retains a conservative `MODEXP_SCRATCH_BYTES` reservation for
historical low-memory scratch around scalar inversion.

## Accumulator Constants

`layout::accumulator` describes the public-input accumulator encoding used by
the current BLS12-381 self-emulation circuits:

- `LIMB_BITS = 56`;
- `LIMBS = 7`;
- `LIMBS_PER_WORD = 4`;
- `POINT_COORDS = 2`;
- `CARRIED_SCALARS = 2`.

It also defines the pairing-batch hash frame:

- `PAIRING_BATCH_PTR = 0x100`;
- one domain-tag word;
- KZG RHS/LHS G1 points;
- accumulator RHS/LHS G1 points.

The domain tag is the ASCII string `pairing-batch-acc-kzg` right-padded to one
EVM word.

## Quotient Limb Constants

`layout::quotient_limb` defines the foreign-field limb shape used by quotient
VM recognizers:

- `LIMBS = 7`;
- `LIN_COEFFS = 6`;
- `PAIRWISE_TERMS = 49`;
- `PAIRWISE_COEFFS = 13`.

These constants are shared by:

- Rust shape recognition in `quotient/mod.rs`;
- template constants for quotient VM decoding;
- Yul helper coefficient arrays.

## Transcript Constants

`layout::transcript` defines conservative absorb-run heuristics:

- scalar absorb width: one word;
- G1 absorb width: one padded G1;
- post-squeeze cushion words.

`ProofCalldataLayout` and `TranscriptBufferLayout` use these constants to size
the streaming transcript buffer. They are guardrails, not protocol constants.

## ABI Constants

The generated verifier entrypoint is `verifyProof(bytes,uint256[])`.

`layout::abi` defines:

- selector length: `0x04`;
- two ABI head words after the selector;
- proof payload start:
  selector + two head words + dynamic proof length word;
- expected proof-head offset.

Templates use these constants to check canonical ABI heads and to compute where
the dynamic `proof` and `instances` payloads begin.

## VK Header Schema

The VK payload starts with a fixed header. `VkHeaderSlot` defines stable word
slots:

- `VkDigest`
- `NumInstances`
- `K`
- `NInv`
- `Omega`
- `OmegaInv`
- `OmegaInvToL`
- `HasAccumulator`
- `AccOffset`
- `NumAccLimbs`
- `NumAccLimbBits`
- `G1Base`
- `G2Base`
- `NegSG2Base`

`VK_HEADER_FIELDS` describes each field by slot, name, and word width.
`VkHeaderLayout` exposes the schema and creates a `VkHeaderBuilder`.

`VkHeaderBuilder` is a checked writer:

- every field insert checks that caller width matches schema width;
- values must match the expected number of words;
- fields may not overflow the header;
- fields may not overlap previously written words;
- `finish` fails if any header word was not written.

This prevents silent drift between the Rust header construction and the
Solidity template that reads the VK payload.

## Theta Slots and PCS Windows

`ThetaSlot` defines historical word offsets rooted at `THETA_MPTR`. The first
region contains:

- Fiat-Shamir challenges (`theta`, `beta`, `gamma`, trash challenge, `y`, `x`,
  `x1`, `x2`, `x3`, `x4`);
- proof G1 slots (`f_com`, `pi`);
- accumulator G1 slots;
- domain/common-polynomial scalar slots;
- quotient/final PCS G1 slots.

`layout::theta_window` then defines fixed PCS windows after `ThetaSlot`:

- rotation points;
- powers of `x1`;
- `q_eval_set`;
- q-eval calldata pointer slot;
- padded G1 identity;
- decoded evaluation buffer start.

These offsets are intentionally historical. Memory planning validates that the
current circuit shape fits the window capacities.

## Trace Namespaces

`layout::trace` defines stable numeric bases for trace LOG topics:

- PCS queries;
- proof commitments;
- proof evaluations;
- quotient identities;
- serialized PCS point sets;
- selector folds.

The gaps are intentional. External trace-comparison scripts rely on broad
families being visually and numerically separated.

## Invariants

- All memory regions generated by the verifier must start at or above `0x80`
  unless they are part of explicitly modeled Solidity-reserved behavior.
- All EIP-2537 G1/G2 encodings use the padded word widths defined here.
- VK header field order, slot widths, and total header length are stable.
- Theta-rooted offsets are compatibility anchors and should not drift silently.
- Precompile gas caps are generated from input lengths or named smoke-test
  constants, not copied by hand into templates.
- Trace namespace IDs are stable because downstream trace equivalence tooling
  may consume them.

## Change Guidance

- Any change to a constant in this module should have a test explaining whether
  the change is a protocol correction, an EVM fork correction, or an intentional
  compatibility break.
- Update `template.rs` and generated Solidity tests when adding template
  constants.
- Treat VK header changes as artifact format changes: deployed verifier/VK
  pairs depend on these offsets.

