# `src/codegen/quotient/mod.rs` Specification

## Responsibility

`quotient/mod.rs` is the producer-side implementation of the compact quotient
numerator VM. It lowers the same quotient identity stream used by the direct
Yul evaluator into:

- a compact bytecode program;
- a deduplicated Fr constant table;
- stack and temporary memory requirements;
- opcode/memory-token usage metadata;
- optional proof-repacking layout helpers.

The runtime consumer of this bytecode is the generated Yul template
`QuotientNumeratorBlock.yul`. The bytecode, constant table, and interpreter
cases form a verifier/VK ABI.

## Source

Source module: `src/codegen/quotient/mod.rs`

Main consumers:

- `src/codegen/generator.rs`, for quotient program construction and direct
  Yul/VM/native planning;
- `src/codegen/template.rs`, for template constants and opcode usage flags;
- `src/codegen/artifact.rs`, for packing byte programs into VK words;
- proof repacking in `generator.rs`.

## Semantics

The verifier reconstructs the batched quotient numerator:

```text
identities: e_0, e_1, ..., e_(m-1)
main scan: acc <- acc * y + e_i
final main scalar: sum_i e_i * y^(m - 1 - i)
```

This forward Horner scan is equivalent to the reverse folding used by the Rust
linearization code. The final scalar stored for the linearization opening is
the negation of the numerator, not a trusted proof evaluation of `h(x)`.

Simple-selector identities still occupy positions in the global `y` batch.
Their values are accumulated into selector buckets rather than the fully
evaluated numerator. Gap/tail exponents let each selector bucket advance only
when necessary while preserving the same `y^(m - 1 - i)` weights.

## Identity and Target Types

`QuotientTarget`

- `Main`: identity contributes to the fully evaluated numerator.
- `Selector(usize)`: identity contributes to a simple-selector commitment
  bucket. The index is into sorted simple selector columns, not directly a
  fixed-column index.

`QuotientIdentityMetadata`

- `global_index`: identity position in the global `y` batch.
- `source`: gate/permutation/lookup/trash source metadata.

`QuotientIdentity`

- `meta`: diagnostic and ordering metadata.
- `lines`: direct Yul assignment lines from `Evaluator`.
- `var`: final Yul variable for direct/native modes.
- `target`: main or selector bucket.
- `expr`: optional typed expression tree used by the VM builder.

`QuotientIdentityParts`

- Separate vectors for gates, permutation, lookup, and trash.
- `sorted_simple`: stable sorted fixed-column indices for simple selectors.
- `all_identities()`: global order concatenation.

## Program Planning Types

`QuotientStructuredTailMode`

- `Off`: all non-inline identities use selected VM/native/direct path.
- `Trash`: trash suffix bypasses the VM as structured Yul.

`QuotientProgramItem`

- `Identity`: interpreted by compact VM.
- `NativePermutation`: marker for a generated permutation callback.
- `NativeLookup`: marker for a generated lookup callback.
- `NativeIdentity`: marker for a selected heavy gate callback.

Native markers are identity-position markers. They preserve fold order while
moving arithmetic into generated Yul callbacks.

`SelectorFoldPlan`

- `gaps_by_identity`: selector gap for selector identities by global index.
- `tail_exponents`: final y-power tail per selector bucket.
- `max_power`: largest exponent that must be materialized.

`QuotientProgramPlan`

- inline gate prefix;
- VM/native stream items;
- native identity bodies;
- sorted simple selector columns;
- native permutation/lookup flags;
- selector fold plan.

## VM Artifact

`QuotientProgramBuild`

- `bytes`: finalized physical bytecode.
- `consts`: deduplicated Fr constants as `U256`.
- `max_stack`: operand stack high-water mark for interpreted bytecode.
- `packed32`: whether physical encoding is packed32.
- `cse_temps`: number of persistent VM temp words.
- `used_ops`: opcode bytes present in finalized program.
- `used_mem_tokens`: memory-token operands present in finalized program.

The generator uses this build to reserve:

- VK quotient constant section;
- VK quotient program section;
- quotient stack memory;
- quotient temp/state memory;
- template switch arms.

## Program Encodings

`QuotientProgramEncoding::Bytes`

- Variable-length bytecode.
- Supports every opcode, including run-compacted fused forms and limb-aware
  byte-only opcodes.
- Default representation.

`QuotientProgramEncoding::Packed32`

- Four-byte instructions.
- High byte is opcode, low 24 bits are primary operand.
- Some fused two-pointer forms append one extra packed word.
- Does not support dynamic run opcodes or limb byte-only opcodes.

`scalar_le_to_be_word`

- Converts native little-endian 32-byte field elements into big-endian EVM
  words for proof repacking.

## Opcode ABI

Opcode assignments are stable verifier/VK ABI values. The table is represented
by `QUOTIENT_OPCODE_TABLE` and surfaced through `QUOTIENT_VM_SPEC`.

Important opcode families:

- pushes:
  `PUSH_CONST`, `PUSH_CONST_U8`, `PUSH_MEM_LITERAL`, `PUSH_MEM_U16`,
  `PUSH_MEM_TOKEN`, `PUSH_MEM_TOKEN_OFFSET`, `PUSH_TEMP`;
- arithmetic:
  `ADD`, `MUL`, `NEG`, `POW5`;
- accumulator leaf operations:
  `ADD_CONST`, `MUL_CONST`, `ADD_MEM_U16`, `MUL_MEM_U16`;
- fused add-mul operations:
  `ADD_MUL_MEM_MEM_CONST_U8`, `ADD_MUL_CONST_U8_MEM_U16`,
  `ADD_MUL_MEM_MEM`;
- run-compacted fused operations:
  `RUN_ADD_MUL_MEM_MEM_CONST_U8`,
  `RUN_ADD_MUL_CONST_U8_MEM_U16`;
- fold operations:
  `FOLD_MAIN`, `FOLD_SELECTOR`;
- persistent temps:
  `STORE_TEMP`, `PUSH_TEMP`;
- native markers:
  `NATIVE_PERMUTATION`, `NATIVE_LOOKUP`, `NATIVE_IDENTITY`;
- limb/foreign-field superinstructions:
  `LIN7`, `BILIN7_ROW`, `BILIN7_PAIRWISE`, `MODARITH7`.

Opcode `0x1a` is intentionally reserved because historical builds used it for
an experimental native trash callback.

## Memory Tokens

`QuotientMem`

- `Literal(u32)`: absolute memory pointer.
- `Token(u8)`: generated memory symbol.
- `TokenOffset(u8, u32)`: generated memory symbol plus byte offset.

`QUOTIENT_MEM_TOKEN_TABLE` maps compact tokens to Yul symbols:

- `L_0_MPTR`
- `L_LAST_MPTR`
- `L_BLIND_MPTR`
- `BETA_MPTR`
- `GAMMA_MPTR`
- `X_MPTR`
- `THETA_MPTR`
- `TRASH_CHALLENGE_MPTR`
- `INSTANCE_EVAL_MPTR`

Tokens protect symbolic addresses whose concrete values depend on the memory
planner.

## Expression Model

`QuotientExpr`

- `Const(U256)`;
- `Mem(QuotientMem)`;
- `Add`;
- `Mul`;
- `Neg`.

This intentionally tiny AST is accepted from:

- typed Halo2 expression conversion;
- normalized generated Yul assignment parsing for fallback identities.

Keeping the AST small makes the VM auditable and makes structural limb
recognition independent of gate names.

## Common Subexpression Elimination

`QuotientCseState`

- VM-level CSE.
- Counts expression keys across all interpreted identities.
- Chooses deterministic temp slots based on estimated savings and key order.
- Tracks emitted temps to avoid duplicate `STORE_TEMP`.

`QuotientInlineCsePlan` and `QuotientInlineCseEmitter`

- Direct-Yul CSE for inline quotient paths.
- Stores selected repeated expressions in memory slots.
- Emits materialization blocks lazily.
- Separate from VM CSE because it stores Yul expressions, not bytecode temps.

CSE is a representation optimization. It must not change fold order or Fr
semantics.

## Program Builder

`QuotientProgramBuilder`

Owns byte-level emission:

- raw byte stream;
- constant table and constant slot map;
- expression variable map for parsed Yul paths;
- current and maximum stack depth;
- limb-op enable flag;
- shape profile counters.

Key methods:

- `with_limb_vm_ops(enabled)`;
- `identity_expr(expr, target, selector_gap, cse)`;
- `native_permutation`;
- `native_lookup`;
- `native_identity`;
- `finish(encoding)`.

`identity_expr` emits each identity as an isolated stack computation followed
by exactly one fold opcode. The stack must be empty at the identity boundary.
This invariant lets native callback markers safely interleave with interpreted
identities.

`finish`:

1. computes CSE temp high-water mark;
2. rejects limb opcodes under packed32;
3. applies run compaction or packed32 lowering;
4. validates finalized bytecode;
5. records opcode and memory-token usage.

## Fused Arithmetic

The builder recognizes compact forms:

- constant loads with one-byte or two-byte slots;
- literal memory loads with `u16` pointers when possible;
- `top += const * mload(ptr)`;
- `top += mload(lhs) * mload(rhs)`;
- `top += mload(lhs) * mload(rhs) * const`;
- long adjacent runs of fused add-mul operations.

These are local bytecode/gas optimizations. Fallback generic stack operations
remain the semantic baseline.

## Limb and Foreign-Field Recognition

Limb-aware opcodes compress recurring seven-limb foreign-field shapes:

- `LIN7`: seven-limb linear combination.
- `BILIN7_ROW`: one limb times a seven-limb vector.
- `BILIN7_PAIRWISE`: full seven-by-seven convolution.
- `MODARITH7`: fused affine foreign-field/ECC identity with optional
  condition, constant, limb blocks, scalar memory terms, and product terms.

Recognition is structural:

- no gate-name dispatch;
- no external lists of gadget names;
- expressions must match exactly;
- coefficients must fit one-byte constant slots for byte-level limb opcodes.

If a shape fails to match, the builder falls back to generic VM emission.

The limb shape constants come from `layout::quotient_limb` and match the
Midfall foreign-field limb packing used by BLS12-381 self-emulation circuits.

## Physical Program Helpers

`compact_quotient_runs`

- Replaces long adjacent fused add-mul operations with counted run opcodes.
- Byte encoding only.
- Preserves the logical operation stream.

`pack_quotient_u32_program`

- Reencodes fixed-size bytecode instructions into packed32 form.
- Panics for byte-only limb/dynamic run opcodes.

`quotient_program_usage`

- Scans finalized bytecode and returns used opcode and memory token sets.
- Lets templates render only reachable interpreter cases.

`validate_quotient_program`

- Offline safety pass over finalized physical bytecode.
- Rejects:
  - unknown opcodes;
  - truncated operands;
  - invalid memory tokens;
  - zero-length runs;
  - malformed dynamic limb opcodes;
  - stack underflow;
  - identity-boundary stack depth errors;
  - final stack leaks;
  - packed32 length not multiple of 4;
  - opcodes not supported by packed32.

This is a build-time proof that the VK-pinned program is safe for the lean Yul
interpreter to execute.

## Proof Repacking Layout

`RepackedProofLayoutPlan`

- Built from `ProofCalldataLayout`.
- Records compressed G1 groups before scalar evals, number of eval scalars,
  and number of PCS point-set evals.
- Computes native compressed proof length and Solidity repacked proof length.

`RepackedProofScalarLayout` is test-only and exposes eval/q-eval scalar
offsets in the repacked proof.

## Invariants

- Opcode numbers, operand widths, memory tokens, stack effects, and template
  cases form one ABI and must change together.
- Each interpreted identity starts and ends with an empty operand stack.
- Native callbacks appear only at identity boundaries.
- Every identity, including selector identities, consumes exactly one global
  `y` position.
- Selector gap/tail folding must produce the same powers as the global reverse
  Rust fold.
- Constant-table insertion is deterministic.
- Limb superinstructions are optional structural compression only.
- Finalized VM bytecode is validated before it can be placed in the VK.

## Change Guidance

- Update `QUOTIENT_OPCODE_TABLE`, template constants, Yul interpreter cases,
  usage scans, validators, and tests in the same patch when adding an opcode.
- Keep packed32 support explicit; dynamic byte-only encodings should remain
  rejected by packed32 lowering.
- Extend the offline validator before trusting a new dynamic byte format.
- Prefer typed `QuotientExpr` lowering over parsing generated Yul.
- Keep shape recognizers structural and fallback-safe.

