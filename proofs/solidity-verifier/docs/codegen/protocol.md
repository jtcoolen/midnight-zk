# `src/codegen/protocol.rs` Specification

## Responsibility

`protocol.rs` derives a typed verifier protocol plan from a
`midnight_proofs::plonk::ConstraintSystem<Fq>`. It is the codegen-time bridge
between Midfall verifier semantics and generated Solidity proof-reading,
quotient, and PCS code.

The module decides:

- which commitments are read from the proof and in what order;
- which scalar evaluations are read from the proof and in what order;
- which fixed/simple selector evaluations are omitted from proof scalars;
- which KZG PCS queries are checked;
- which common polynomials and rotation points must be computed locally;
- how many quotient identities exist by family;
- stable trace topic IDs for quotient identities and PCS queries.

It does not render Yul and does not allocate memory.

## Source

Source module: `src/codegen/protocol.rs`

Main consumers:

- `ConstraintSystemMeta` in `util.rs`;
- `ProofCalldataLayout` in `proof_layout.rs`;
- `pcs.rs` query construction;
- `generator.rs` identity manifest and proof count reporting;
- trace-equivalence tests.

## Query and Read Types

`QueryKey`

- Identifies a column query by column index and rotation.
- `tuple()` returns the legacy `(usize, i32)` representation still used by
  `ConstraintSystemMeta` and `Data` maps.

`CommitmentRead`

- Classifies G1 commitments read from proof calldata:
  `Advice`, `LookupMultiplicity`, `PermutationProduct`, `LookupHelper`,
  `LookupAccumulator`, `Trash`, `Quotient`.
- The stream is primarily used for sizing and transcript order.
- `is_quotient()` identifies quotient limb commitments.

`PermutationZEval`

- Classifies permutation product openings:
  - `Cur`: at `x`;
  - `Next`: at `omega * x`;
  - `Last`: at `omega^rotation_last * x`.

`EvalRead`

- Classifies scalar evaluations in the main eval block:
  committed instance, advice, fixed, permutation common, permutation product,
  lookup multiplicity, lookup helper, lookup accumulator, and trash.

`PcsQuerySource`

- Classifies KZG queries.
- `rotation(rotation_last)` returns the rotation used for the opening point.
- Includes a synthetic `Linearization` query for the computed linearized
  commitment.

`CommonPoly`

- Describes locally computed common polynomial values:
  rotation points, `L0`, `LLast`, and `LBlind`.

## Proof Read Plan

`ProofReadPlan` contains:

- `commitments`: G1 read schedule in transcript/proof order;
- `evals`: scalar read schedule in proof order.

The commitment schedule mirrors Midfall verifier order:

1. advice commitments by phase;
2. lookup multiplicity commitments;
3. permutation product commitments;
4. lookup helper commitments and lookup accumulator commitments;
5. trash commitments;
6. quotient commitments.

The scalar schedule is:

1. committed instance evaluations only for columns whose index is less than
   `num_committed_instances`;
2. advice evaluations;
3. fixed evaluations excluding simple selector columns;
4. permutation common evaluations;
5. permutation product evaluations at current/next/last as required;
6. lookup multiplicity, helper, and accumulator evaluations;
7. trash evaluations.

Non-committed instance columns are evaluated locally from public inputs and do
not appear in the proof scalar stream.

Simple selector fixed columns are also absent from the proof scalar stream.
They are reintroduced through the quotient and linearization path.

## Protocol Plan Construction

`ProtocolPlan::from_constraint_system(cs, nb_committed_instances)` derives:

- fixed column count;
- permutation columns and chunking (`cs.degree() - 2`);
- lookup helper chunk counts;
- trash argument count;
- quotient limb commitment count, depending on `OUTER_SINGLE_H_COMMITMENT`;
- advice/fixed/instance query keys in upstream order;
- simple selector column set;
- phase-packed advice and challenge remappings;
- `rotation_last = -(blinding_factors + 1)`;
- proof commitment and eval schedules;
- PCS query schedule;
- common polynomial requirements;
- quotient identity counts;
- trace IDs.

The phase remapping preserves the Midfall convention: advice and challenge
columns are declared in column order but transcript reading and challenge
squeezing happen phase by phase.

## PCS Query Schedule

The PCS query list includes:

- advice queries;
- committed instance queries;
- permutation product queries;
- lookup multiplicity/helper/accumulator queries;
- trash queries;
- non-simple fixed queries;
- permutation common queries;
- one synthetic linearization query.

Simple multiplicative selector queries are skipped directly. Their commitments
are represented by the synthetic linearization commitment, not by independent
proof evals.

## Common Polynomial Planning

`used_lagrange(uses_permutation, uses_lookup, uses_trash)` returns which
Lagrange evaluations must be materialized:

- permutation or lookup requires `L0`, `LLast`, and `LBlind`;
- trash requires rotation zero.

The final `common_polys` also includes every rotation point required by the PCS
query list. `num_rotations` counts distinct rotation points after including
committed-instance rotations.

## Quotient Identity Counts

`QuotientIdentityPlan` records counts by source family:

- gates: total gate polynomial count;
- permutation: first boundary, last boundary, inter-set continuity, and
  per-set product identities;
- lookup: three identity classes per lookup;
- trash: one per trash argument.

`total()` is the global identity count in the `y` batch. The global order is
gates, permutation, lookup, trash. This order must match the numerator and
linearization code paths.

## Validation

`ProtocolPlan::validate` catches drift between fields:

- simple selector count must match the selector column set;
- quotient commitment count must match the schedule;
- grouped commitment counts must cover the schedule;
- non-quotient commitment count must match derived category counts;
- simple selector fixed columns must not appear in proof eval reads;
- permutation product eval count must be `3 * sets - 1` when sets exist;
- proof scalar reads and PCS queries must agree on opened values;
- advice commitments must not be absorbed without corresponding openings.

Validation runs during construction and panics on invalid plans because stale
protocol assumptions would make generated verifier bytecode unsound or
non-functional.

## Expression Visitors

`used_query(expression)` walks a Halo2 expression and collects fixed, advice,
instance, and challenge references. It is the local typed equivalent of
expression visitors used by verifier libraries.

The generator uses this style to validate and lower expressions without
string-matching generated Yul.

## Invariants

- Proof order preserves Midfall verifier transcript order.
- PCS query order preserves Midfall KZG multi-open order and ends with the
  synthetic linearization query.
- Simple selector fixed columns are omitted from proof scalar reads.
- Non-committed instances are not read from the proof.
- Every planned PCS query has a matching eval source, unless it is locally
  computed linearization.
- Trace IDs are assigned by order and stable base namespaces.

## Change Guidance

- If `midnight_proofs` changes verifier proof-read order, update this module
  first.
- Keep `ConstraintSystemMeta` as a mirror of this plan, not an independent
  source of protocol truth.
- Update proof-layout, `Data`, PCS, quotient manifest, and trace tests for any
  new `EvalRead` or `PcsQuerySource` variant.
- Expand validation before relying on a new protocol shape in templates.

