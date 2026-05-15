# `src/codegen/pcs.rs` Specification

## Responsibility

`pcs.rs` plans and emits the KZG multi-open verification path. It mirrors
Midfall's `multi_prepare` logic in generated Yul:

- build the query list;
- optionally append dummy queries for fewer point sets;
- construct and sort intermediate point sets;
- derive PCS memory requirements;
- emit Yul blocks for q-eval folding, final commitment construction, and
  pairing input preparation.

The module is the PCS side of the verifier. It consumes `ProtocolPlan` and
`Data` and produces both planning artifacts and Yul code blocks.

## Source

Source module: `src/codegen/pcs.rs`

Main consumers:

- `src/codegen/generator.rs`, for memory requirements and PCS computations;
- `src/codegen/memory.rs`, for `PcsMemoryRequirements`;
- trace tests comparing Rust and Solidity PCS internals.

## Query Model

`Query`

- `rotation`: opening point is `omega^rotation * x`;
- `comm`: padded G1 commitment handle;
- `eval`: claimed evaluation word.

`queries(meta, data)`

- Maps every `PcsQuerySource` in `meta.protocol.pcs_queries` into a concrete
  `Query`.
- The synthetic `Linearization` query uses:
  - `data.computed_quotient_comm`;
  - `data.computed_quotient_eval`.

`query_from_plan`

- Resolves every query source family:
  advice, committed instance, permutation Z, lookup multiplicity/helper/
  accumulator, trash, fixed, permutation common, and linearization.

## Dummy Queries

`DummyQuery`

- `query_index`: index into the raw query list whose commitment is reused;
- `rotation`: additional point for that commitment;
- `eval`: supplied later by a dummy proof scalar word.

`compute_dummy_queries(raw_queries)`

Mirrors Midfall's fewer-point-sets utility:

1. Group queries by commitment identity.
2. Track rotations per commitment group.
3. Compute the union of all non-singleton point sets.
4. Emit missing `(first_index, rotation)` pairs so every non-singleton group
   has the same point set.

Ordering is deterministic: group insertion order, then union point insertion
order.

`augment_queries_with_dummies(raw_queries, dummy_eval_words)`

- Appends concrete dummy queries using caller-provided eval words.
- Asserts that the number of dummy eval words matches `compute_dummy_queries`.

Dummy queries affect:

- proof scalar count;
- decoded eval memory size;
- PCS point-set construction;
- proof repacking.

## Intermediate Sets

`CommitmentEntry`

- `set_index`: point-set index;
- `comm`: commitment handle;
- `evals`: evaluations aligned with that point set.

`IntermediateSets`

- `commitments`: unique commitments with aligned eval vectors;
- `point_sets`: distinct sorted point sets.

`construct_intermediate_sets_impl`

Builds point sets in four conceptual steps:

1. Assign each distinct rotation a point index and group queries by commitment.
2. Bucket commitments by their set of point indices.
3. Align each commitment's eval vector with sorted point indices.
4. Convert point-index sets back into rotation lists.

Duplicate `(commitment, rotation)` queries are allowed only when their evals
agree. Conflicting duplicates panic because the proof would claim two values
for one polynomial at one point.

`sort_sets`

- Sorts point sets by ascending cardinality.
- Ties are broken by original set index.
- Rewrites each commitment entry's `set_index`.

This sort order matches Midfall KZG verifier behavior and is important for
trace equivalence.

`intermediate_sets(meta, data)`

- Builds raw queries.
- Appends dummy queries when `data.dummy_eval_words` is non-empty.
- Constructs and sorts intermediate sets.

## Memory Requirements

`memory_requirements(meta, data)`

Derives:

- distinct rotation point word count;
- maximum number of `x1` powers;
- `q_eval_set` word count;
- rolled q-eval source-address table words;
- trace q-com MSM term count;
- production fused final MSM shape.

`num_point_sets(meta, data)`

- Returns final point-set count after dummy-query planning.

`num_dummy_queries(meta, data)`

- Returns dummy eval count for a raw query topology.

`static_working_memory_size`

- Returns fixed low-memory PCS pairing helper words.

## Emitted PCS Blocks

`computations(meta, data, memory, truncated_challenges, trace)`

Returns a list of Yul code blocks. The template renders each block separately.
The high-level block sequence is:

1. Pre-compute rotation points `x * omega^rot`.
2. Pre-compute powers `x1^i`.
3. Compute `q_eval_set` vectors for each point set.
4. In trace builds, materialize and log per-set `q_com` points.
5. Compute `f_eval` by Lagrange interpolation at `x3`.
6. Build final commitment through a fused final MSM using `x4` powers.
7. Prepare pairing inputs: `lhs` and `rhs` for the final KZG pairing.

The final pairing equation corresponds to the KZG check with proof commitment
`pi`, final commitment, generator correction by `v`, and evaluation challenge
`x3`.

## q-Eval Strategies

For each point set, q-eval folding can be:

- unrolled, for small or ragged sets;
- rolled, for wide memory-backed sets.

The rolled path stages eval source addresses into
`pcs_q_eval_source_table_mptr`, then loops over commitments and rotations.
This reduces unrolled basic-block size and repeated power loads.

The strategy is shared between planning and emission so memory requirements
match actual generated code.

## Linearization Query

The synthetic linearization commitment represents:

- quotient limb commitments scaled by `(1 - x^n)` and powers of `x`;
- simple selector commitments scaled by selector bucket accumulators.

Its expected opening scalar is `data.computed_quotient_eval`, which is the
negated reconstructed numerator. It is not an opening of `h(x)`.

`linearization_term_count(meta)` gives the number of MSM terms represented by
that synthetic commitment: quotient limbs plus simple selector commitments.

## Trace Behavior

When `trace` is enabled, the module emits additional blocks/logs for:

- serialized PCS point sets;
- per-set q-com materialization.

Trace-only q-com materialization re-runs the MSM logic used by the production
fused final MSM so trace output can be compared against Rust.

## Truncated Challenges

When `truncated_challenges` is true, the generated PCS path mirrors
Midfall's truncated-challenge behavior:

- `x3` is masked as required by the template path;
- stored powers of `x1` / `x4` are truncated where Midfall truncates them;
- internal full-precision accumulators remain full precision where the Rust
  iterator computes powers before applying truncation.

## Invariants

- Query order must match `ProtocolPlan::pcs_queries`.
- Dummy queries are appended only after raw queries and only when matching
  dummy eval words exist.
- Intermediate point sets are sorted by cardinality with stable tie-breaks.
- Every commitment entry's eval vector length matches its point set length.
- q-eval memory requirements must match the chosen emission strategy.
- Final MSM term count is a codegen assertion.
- Trace-only blocks must not be read by production verifier logic.

## Change Guidance

- Update `protocol.rs` before adding a new PCS query source.
- Keep dummy-query planning deterministic; proof repacking and transcript order
  depend on it.
- When optimizing q-eval or final MSM emission, update memory requirements and
  trace equivalence tests in the same change.
- Treat the linearization query as a synthetic PCS query, not a real proof
  commitment.

