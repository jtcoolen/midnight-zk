# `src/codegen/template.rs` Specification

## Responsibility

`template.rs` defines the Askama data models passed into Solidity/Yul
templates. It deliberately contains plain render data, not high-level planning
logic. Planning happens in Rust modules such as `generator`, `memory`,
`proof_layout`, `protocol`, `pcs`, and `quotient`; templates consume already
validated facts.

The module owns:

- template constants rendered into Solidity;
- VK contract render model;
- verifier contract render model;
- standalone quotient evaluator render model;
- layout validation before rendering;
- small Askama filters.

## Source

Source module: `src/codegen/template.rs`

Templates:

- `templates/Halo2Verifier.sol`
- `templates/Halo2VerifyingKey.sol`
- `templates/Halo2QuotientEvaluator.sol`
- shared Yul partials referenced by those templates.

## Template Constants

`TemplateConstants`

Bundles constants for rendering:

- word, scalar, G1, G2, and precompile input byte widths;
- EIP-2537 constants;
- EIP-198 modexp constants;
- accumulator constants;
- quotient VM constants.

`Default` builds this struct from `layout.rs` and `quotient/mod.rs`, so the
templates do not carry duplicated literals.

Important nested structs:

- `Eip2537TemplateConstants`
- `ModexpTemplateConstants`
- `AccumulatorTemplateConstants`
- `QuotientVmOpcodeTemplateConstants`
- `QuotientVmMemTokenTemplateConstants`
- `QuotientVmTemplateConstants`

The module also defines BLS12-381 base field modulus words and square-root
exponent words for generated decompression/helpers.

## VK Model

`Halo2VerifyingKey`

Fields:

- `constructor_payload_mptr`: constructor memory base for returning VK bytes;
- `constants`: header words plus optional quotient constants/program words;
- `fixed_comms`: padded fixed commitments;
- `permutation_comms`: padded permutation commitments;
- quotient constant/program section offsets and word counts.

`VK_RUNTIME_PREFIX = 0xfe`

- The external VK runtime is prefixed with `INVALID`.
- Payload offsets are relative to the byte after this prefix.
- The prefix makes direct execution of the data contract fail immediately and
  gives the verifier a stable codehash over prefixed runtime bytes.

`payload_layout`

- Reconstructs the typed `VkPayloadLayout`.
- Checks quotient constant/program offsets against the typed layout.

`validate_payload_layout`

- Verifies that typed payload length equals rendered payload length.

`render`

- Calls the Askama renderer and maps Askama format errors into `fmt::Error`.

## Verifier Model

`Halo2Verifier`

This is the complete data model for `Halo2Verifier.sol`. It contains:

- template constants;
- trace and gas-checkpoint flags;
- quotient helper flags;
- precompile gas caps;
- VK embedding or external VK codehash/length information;
- public instance count and domain exponent;
- proof length and ABI offsets;
- codegen layout snapshots;
- verifier memory layout;
- VK header template slots;
- proof pointers;
- user phase counts;
- lookup/permutation/trash/quotient/eval/point-set counts;
- commitment memory bases;
- PCS memory requirements;
- quotient external frame and expected quotient codehash/length;
- quotient inline, VM, post-VM, native, and PCS computation blocks;
- simple selector columns;
- trace topic bases;
- fixed commitment memory base;
- feature flags for truncated challenges and fewer point sets;
- public accumulator schema and fixed bases;
- accumulator MSM scratch pointer.

`validate_layout`

Before rendering, the verifier model checks:

- memory layout validity;
- template `proof_cptr` equals typed proof layout start;
- proof length equals typed proof length;
- proof end equals `num_instance_cptr`;
- instance data starts one word after the instance length word;
- VK payload does not overlap challenge slots;
- quotient commitment pointer equals typed proof section start;
- selector accumulator base follows decompressed proof commitments;
- external quotient frame contains VK, challenges, theta/common slots, and
  decoded evals when enabled;
- external quotient output length is correct;
- selector output does not overlap the copied external frame.

These checks catch stale template constants and memory cursor drift before
Solidity is emitted.

## External Quotient Model

`QuotientExternal`

- `frame_base`: copied memory frame start;
- `frame_len`: copied frame byte length;
- `output_len`: expected returned bytes;
- `magic`: version tag.

Helper methods:

- `frame_end`;
- `contains_range`;
- `disjoint_range`;
- `validate_contains`.

Both verifier and standalone quotient evaluator validation use the same frame
checks.

`Halo2QuotientEvaluator`

Render model for standalone quotient evaluator. It includes:

- same template constants and quotient helper flags as verifier;
- verifier memory layout;
- VK/challenge/theta/eval frame pointers;
- quotient external frame;
- quotient computation blocks;
- quotient program metadata;
- simple selector columns and trace bases.

`validate_layout`

- Ensures the evaluator's copied frame includes every input range.
- Ensures the output frame has the expected size.
- Ensures output does not overlap copied input frame.

## Quotient Program Template Model

`QuotientProgram`

- `consts`: Fr constant table in VK payload.
- `chunks`: program words in VK payload.
- `len`: program byte length before word padding.
- `packed32`: physical encoding flag.
- `cse_temps`: VM temp words.
- `op_usage`: switch arms required by the program.
- `mem_usage`: memory-token switch arms required by the program.

`QuotientVmOpcodeUsage` and `QuotientVmMemUsage` are generated from scanned
bytecode. They reduce emitted interpreter code by omitting unreachable cases.

`QuotientSelectorTail`

- Describes final selector bucket tail updates after the VM stream.

## Verifier Codegen Layout Snapshot

`VerifierCodegenLayout`

Carries:

- proof layout;
- memory layout;
- VK header slots;
- transcript layout;
- optional quotient external frame.

This is embedded in the template model so `validate_layout` can compare render
fields against typed planning outputs.

## Askama Filters

`hex`

- Renders a lower-hex value as an even-width Solidity/Yul literal.

`hex_padded`

- Renders a lower-hex value padded to a requested nibble width.

These filters keep numeric literal formatting consistent across templates.

## Invariants

- Templates receive planned facts; they should not derive protocol structure.
- VK payload layout must match rendered bytes.
- External VK runtime includes the `INVALID` prefix, while payload sections are
  offset from after the prefix.
- Verifier and quotient evaluator frame validation must agree.
- Production render paths should be `view`-compatible; gas checkpoint LOGs are
  debug-only render paths.
- All precompile gas caps rendered into templates come from `layout.rs`.

## Change Guidance

- Add new template fields only after the planning module that owns the value is
  updated.
- Extend `validate_layout` whenever a new pointer, frame, or section is added.
- Keep template constants built from Rust-side spec tables.
- When changing VK runtime prefix semantics, update codehash computation,
  `extcodecopy` offsets, VK layout tests, and deployment docs together.

