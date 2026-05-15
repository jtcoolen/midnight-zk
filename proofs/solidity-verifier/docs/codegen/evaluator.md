# `src/codegen/evaluator.rs` Specification

## Responsibility

`evaluator.rs` lowers Halo2 / Midfall quotient numerator identities to direct
Yul arithmetic. It walks the constraint system and emits Yul lines that compute
identity contributions at the verifier challenge point `x`.

Despite the file name, this module does not evaluate the quotient polynomial
`h(x)`. It reconstructs the batched quotient numerator `nu_y(x)` identity by
identity. The generated verifier later stores `-nu_y(x)` as the expected
opening scalar for the linearized commitment. The commitment side carries the
quotient limb factor `(1 - x^n)`.

The module is used in three ways:

- direct inline quotient paths;
- native callback blocks for selected VM markers;
- building typed quotient identities that the compact VM can lower.

## Source

Source module: `src/codegen/evaluator.rs`

Main consumers:

- `src/codegen/generator.rs`, when constructing quotient identity parts,
  direct Yul blocks, native callbacks, and structured loop bodies;
- `src/codegen/quotient/mod.rs`, indirectly through `QuotientIdentity` values
  that carry both Yul lines and typed expressions.

## Main Types

`Evaluator<'a>`

- `cs`: source `ConstraintSystem<Fq>`.
- `meta`: `ConstraintSystemMeta` for query ordering, selector handling,
  permutation chunking, lookup chunking, and proof shape.
- `data`: concrete `Data` handles for every evaluation, challenge, common
  polynomial, commitment, and memory pointer.
- `use_pow5_helper`: enables an optional direct-Yul peephole for fifth powers.
- `var_counter`: per-identity local variable suffix counter.
- `var_cache`: per-identity expression-text cache, used to avoid repeated
  emission of the same expression inside one identity.

`GateComputation`

- Yul lines and final variable for one gate polynomial.
- Metadata includes gate index/name, constraint index/name, polynomial index,
  and optional simple selector fixed-column index.
- Simple selector metadata is later used to target the selector linearization
  bucket instead of the fully evaluated numerator bucket.

## Public Methods

`new(cs, meta, data)`

- Binds an evaluator to one constraint system, one protocol metadata snapshot,
  and one concrete data map.

`with_pow5_helper(enabled)`

- Enables optional direct-Yul lowering through `q_pow5`.
- This is a representation optimization only.

`reset_locals()`

- Clears local variable numbering and expression cache.
- Identity emitters reset between independent identity contributions so Yul
  variables do not leak between blocks.

`evaluate_expression(expression)`

- Emits Yul for one Halo2 expression and returns `(lines, final_var)`.

`compress_expressions_with_challenge_var(expressions, challenge_var)`

- Folds expressions as `acc = acc * challenge + expr`.
- Used by structured lookup/trash paths that hoist challenge loads.

`lookup_shared_prefix_f_plus_beta(...)`

- Recognizes wide parallel lookup input chunks that share a prefix and have
  adjacent final limbs.
- Emits one prefix compression and a loop over adjacent tails, storing
  `compressed + beta` values into a caller-provided memory region.

## Identity Emitters

### Gates

`gate_computations_tagged`

- Iterates over `cs.gates()`.
- Emits each `gate.polynomials()` expression.
- Tags each gate polynomial with the first simple selector, if present.
- The selector index comes from `gate.queried_selectors()` after Midfall's
  direct selector-to-fixed conversion, so selector index equals fixed-column
  index.

Gate identities preserve upstream order:

```text
for gate in cs.gates():
  for polynomial in gate.polynomials():
    emit identity
```

### Permutation

`permutation_computations`

Mirrors Midfall permutation identity evaluation. For each permutation argument:

1. first-set boundary:
   `L0 * (1 - z_0_cur)`;
2. last-set boundary:
   `LLast * (z_last^2 - z_last)`;
3. set-to-set continuity for every set after the first:
   `L0 * (z_i_cur - z_(i-1)_last)`;
4. per-set product equality over the chunked permutation columns:
   `(1 - (LLast + LBlind)) * (left_i - right_i)`.

The product equality uses:

- `beta` and `gamma` from verifier memory;
- permutation common polynomial evaluations from `Data`;
- the scalar field `DELTA` constant;
- `x` from verifier memory.

All emitted arithmetic is modulo the BLS12-381 scalar field using `addmod` and
`mulmod`.

### Lookup

`lookup_computations`

Mirrors Midfall LogUp lookup identities. For each lookup argument:

1. boundary:
   `(L0 + LLast) * z_eval`;
2. helper identity per helper chunk:
   `h_eval * product(f_j + beta) - sum_j product_{k != j}(f_k + beta)`;
3. accumulator identity:
   `active * ((z_next - z - selector * sum(h)) * (table + beta) + m)`.

Lookup compression uses `theta`:

```text
compressed = (((0 * theta + e0) * theta + e1) ... )
```

The helper identity computes partial products by prefix/suffix products, not by
division, so it avoids runtime inversions.

The accumulator identity uses:

- active rows: `1 - (LLast + LBlind)`;
- selector expression from the chunked lookup;
- compressed table expression plus `beta`;
- multiplicity evaluation `m`.

### Trash

`trashcan_computations`

Mirrors Midfall trash argument evaluation:

```text
compressed = trash_challenge-fold(argument.constraint_expressions())
constraint = compressed - (1 - selector) * trash_eval
```

Trash compression deliberately uses the dedicated trash challenge, not
`theta`. The template is responsible for squeezing and storing
`TRASH_CHALLENGE_MPTR` before the quotient block runs.

## Expression Lowering

The expression evaluator handles Halo2 expression forms:

- constants;
- selectors;
- fixed queries;
- advice queries;
- instance queries;
- challenges;
- negation;
- sum;
- product;
- scaling.

`Data` maps each query to either:

- a memory-backed `Word` such as decoded proof evaluations;
- a constant literal such as `1` for simple selectors;
- a challenge/common-polynomial slot such as `THETA_MPTR` or `L_0_MPTR`.

The evaluator tries to keep emitted Yul compact:

- repeated expressions inside one identity can reuse cached variables;
- sums are collected into coefficient/constant form when possible;
- product factors can be flattened;
- optional `q_pow5` lowering recognizes repeated fifth-power structure.

## Local Variable Discipline

Each emitted identity is independent:

- `reset()` clears the variable counter and cache;
- `fresh_var()` produces `v0`, `v1`, etc. for one identity;
- final output is returned as a variable name;
- the caller is responsible for folding that variable into the global `y`
  accumulator.

This discipline lets `generator.rs` interleave direct identities, VM
identities, native callback markers, and structured loops while preserving the
same quotient identity stream.

## Invariants

- Identity order must match Midfall `partially_evaluate_identities`.
- Every emitted operation is over Fr via `addmod(..., r)` and
  `mulmod(..., r)` unless it is a pointer/control-flow operation.
- Simple selectors are represented as constants where appropriate and do not
  consume proof scalar evaluation slots.
- Non-committed instance evaluations are read from locally computed instance
  interpolation slots; committed instances use proof eval slots.
- Trash compression uses `TRASH_CHALLENGE_MPTR`, not `THETA_MPTR`.
- No Yul variable from one identity may be referenced by another identity.

## Change Guidance

- When upstream Midfall changes identity formulas, update the corresponding
  emitter here first, then update quotient VM expression lowering and trace
  equivalence tests.
- Keep comments near formulas tied to source semantics, not gas anecdotes.
- If adding a new expression peephole, make sure the generic fallback remains
  the semantic source of truth.
- Do not introduce string-only expression parsing when a typed Halo2
  expression is available.

