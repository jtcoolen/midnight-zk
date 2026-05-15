# Codegen Module Specifications

This directory contains one specification document for each Rust module under
`src/codegen`. The goal is to make the generated Solidity verifier auditable
from the Rust side: every module has a documented responsibility, the key data
it owns, the invariants it preserves, and the parts of the generator pipeline
that depend on it.

The codegen pipeline is intentionally split into typed planning modules and
plain Askama template data. The generator should not hide important verifier
facts inside template string arithmetic. Instead, protocol shape, proof layout,
VK payload layout, memory layout, quotient bytecode, PCS queries, and template
inputs are derived and validated in Rust before Solidity is rendered.

## Module Index

- [`artifact.md`](artifact.md): VK payload section map and quotient program
  word packing.
- [`config.md`](config.md): environment-driven codegen tuning knobs.
- [`evaluator.md`](evaluator.md): direct Yul lowering of Halo2 quotient
  numerator identities.
- [`generator.md`](generator.md): top-level orchestration, public rendering
  APIs, VK generation, layout convergence, quotient planning, proof repacking.
- [`layout.md`](layout.md): shared constants for ABI, EVM memory, EIP-2537,
  VK headers, theta windows, trace namespaces, and quotient limb shapes.
- [`memory.md`](memory.md): verifier memory planner and phase-aware overlap
  validation.
- [`mod.md`](mod.md): public codegen facade, accumulator schema, errors,
  evaluation counts, and integration tests.
- [`pcs.md`](pcs.md): KZG multi-open query planning and Yul emission.
- [`proof_layout.md`](proof_layout.md): Solidity-facing proof calldata and
  transcript buffer layout.
- [`protocol.md`](protocol.md): typed proof-read, quotient identity, and PCS
  query plan derived from the `midnight_proofs` constraint system.
- [`quotient.md`](quotient.md): compact quotient-numerator VM producer,
  opcode ABI, expression lowering, CSE, limb recognizers, and verifier safety
  validation.
- [`template.md`](template.md): Askama data models for verifier, VK, and
  quotient evaluator contracts.
- [`util.md`](util.md): metadata bridge, concrete data handles, pointer/value
  renderers, formatting helpers, and BLS encoding utilities.

## End-to-End Flow

1. `SolidityGenerator::try_new` receives KZG params, a Midfall verifying key,
   the public instance count, and the number of committed instance columns. It
   validates the currently supported instance-column shape and builds
   `ConstraintSystemMeta` through `ProtocolPlan::from_constraint_system`.
2. `ProtocolPlan` determines the verifier proof-read order: advice
   commitments by phase, lookup and permutation commitments, trash
   commitments, quotient commitments, scalar evaluations, PCS queries, common
   polynomial requirements, and quotient identity counts.
3. `ProofCalldataLayout` maps the protocol plan into concrete ABI byte
   offsets. This layout is shared by templates, `Data`, and the off-chain
   proof repacker.
4. `generate_base_vk` builds the static VK header and EIP-2537-padded fixed
   and permutation commitments. `generate_vk` reserves, converges, and fills
   the quotient constant and program sections.
5. `meta_data_for_stable_static_layout` iterates because dummy PCS query
   planning can change evaluation counts, which changes transcript and memory
   sizing, which can change `VK_MPTR`. The loop stops only after `VK_MPTR`,
   metadata, `Data`, and `VerifierMemoryLayout` agree.
6. `Data` binds logical protocol reads to concrete memory and calldata handles:
   proof commitments, decoded evaluations, VK commitments, challenges, common
   polynomial slots, quotient outputs, PCS inputs, and dummy eval words.
7. `Evaluator` can emit direct Yul for gates, permutation identities, lookup
   identities, and trash identities. `quotient` can instead lower the same
   identity stream into a compact VM program stored in the VK payload.
8. `pcs` builds the KZG query list, optional dummy queries, intermediate point
   sets, memory requirements, and final multi-open Yul blocks.
9. `template` receives fully planned structs (`Halo2Verifier`,
   `Halo2VerifyingKey`, and `Halo2QuotientEvaluator`) and renders Solidity/Yul
   after layout validation.

## Design Rules

- The generated verifier must preserve the transcript and proof cursor order
  of `midnight_proofs` / Midfall.
- Numeric offsets should be named in `layout.rs` or planned in
  `memory.rs` / `proof_layout.rs`, not duplicated in templates.
- A VK payload is treated as a typed artifact. Offsets for the header,
  quotient constants, quotient program, fixed commitments, and permutation
  commitments are validated before rendering.
- The compact quotient VM is a verifier/VK ABI. Opcode bytes, operand widths,
  memory tokens, stack behavior, and Yul template cases must evolve together.
- The verifier reconstructs the batched quotient numerator `nu_y(x)` and
  stores its negation for the linearization opening. It does not trust a proof
  evaluation of the quotient polynomial `h(x)`.
- Memory reuse must be represented as phase-bounded lifetimes. Any overlap
  between live ranges is a codegen bug.
- Trace and gas-checkpoint render paths are debug surfaces. Production render
  paths should remain `view`-compatible and avoid `LOG` opcodes.
