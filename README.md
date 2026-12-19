# lzo1x-999

Clean-room Rust implementation of the LZO1X-999 (level-9) encoder producing standard LZO1X streams.

- **`#![no_std]`** (requires `alloc`, optional `std` feature)
- **`#![forbid(unsafe_code)]`**
- **Zero dependencies**
- **Checked allocations** via `try_encode_lzo1x_999`, `try_encode_lzo1x_999_traced`, and `encode_lzo1x_999_into`
- **Parse introspection** via `Trace` bitflags covering all five LZO1X match shapes, lookahead deferrals, shortening rules, and chain limits

## Usage

Add `lzo1x-999` to your `Cargo.toml`:

```toml
[dependencies]
lzo1x-999 = "0.1"
```

For `no_std` environments (with `alloc`):

```toml
[dependencies]
lzo1x-999 = { version = "0.1", default-features = false }
```

### Example

```rust
use lzo1x_999::{encode_lzo1x_999, encode_lzo1x_999_traced, try_encode_lzo1x_999};

let input = b"ABCDABCDABCDABCDABCD";
let compressed = encode_lzo1x_999(input);
assert!(compressed.len() < input.len());
assert!(compressed.ends_with(&[0x11, 0x00, 0x00]));

// Inspect which parse rules and token shapes were exercised:
let (compressed_traced, trace) = encode_lzo1x_999_traced(input);
assert_eq!(compressed, compressed_traced);
for name in trace.names() {
    let _ = name;
}

// Fallible encoding with checked allocations:
let compressed_checked = try_encode_lzo1x_999(input).expect("allocation failed");
assert_eq!(compressed, compressed_checked);
```

## Stream Format

The encoder produces standard LZO1X streams terminated by the `11 00 00` end marker:

- **Maximum back-reference distance**: `0xBFFF` (49,151 bytes)
- **Maximum match length per token**: `2048` bytes
- **Token shapes**: literal runs, 2-byte pair matches (`distance <= 0x400`), 3-byte after-run matches (`0x801..=0xC00`), short matches (`length 3..=8, distance <= 0x800`), mid matches (`distance <= 0x4000`), and far matches (`0x4001..=0xBFFF`).

## License

Dual-licensed under either:

- MIT license ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
