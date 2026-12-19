# lzo1x-999

**Produce LZO1X-999 streams in pure `no_std` Rust without `liblzo2` or C dependencies, with bounded cyclic working memory and reusable encoder workspaces.**

`lzo1x-999` is for applications that need to emit standard LZO1X compressed streams for existing LZO1X decoders without linking a native C library. It implements the level-9 LZO1X-999 parsing strategy with zero external dependencies, `#![forbid(unsafe_code)]`, and `#![no_std]` support (with `alloc`).

Unlike encoders that index the entire input in memory, `lzo1x-999` uses a fixed-size cyclic match finder (`448 KiB` of hash and link tables, independent of input length). Construct an `Encoder` once and reuse it across streams to avoid reallocating or clearing match-finder tables between calls.

This crate provides encoding only. It does not include a decoder or an archive container.

## Installation

Minimum supported Rust version (MSRV): **1.81**.

```sh
cargo add lzo1x-999
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
lzo1x-999 = "0.1"
```

For `no_std` environments (with `alloc`):

```toml
[dependencies]
lzo1x-999 = { version = "0.1", default-features = false }
```

## Quick Start

### One-shot encoding

```rust
use lzo1x_999::encode_lzo1x_999;

let input = b"ABCDABCDABCDABCDABCD";
let compressed = encode_lzo1x_999(input);

assert!(compressed.len() < input.len());
assert!(compressed.ends_with(&[0x11, 0x00, 0x00]));
```

### Reusable workspace and fallible encoding

For batch workloads or memory-constrained environments, reuse a single `Encoder` and append into a caller-owned buffer. All `try_*` and `*_into` APIs return `Result<_, Error>` on allocation failure, and `*_into` methods restore `out` to its original length if an allocation fails mid-stream:

```rust
use lzo1x_999::{Encoder, Error};

fn compress_batch(chunks: &[&[u8]]) -> Result<Vec<Vec<u8>>, Error> {
    let mut encoder = Encoder::try_new()?;
    let mut out = Vec::new();
    let mut results = Vec::with_capacity(chunks.len());

    for chunk in chunks {
        out.clear();
        encoder.encode_into(chunk, &mut out)?;
        results.push(out.clone());
    }

    Ok(results)
}
```

### Parse introspection

For compatibility testing and diagnosing compression decisions, the `*_traced` APIs return a `Trace` bitset alongside the identical compressed stream:

```rust
use lzo1x_999::{encode_lzo1x_999_traced, Trace};

let (compressed, trace) = encode_lzo1x_999_traced(b"ABCDABCDABCDABCDABCD");
assert!(trace.contains(Trace::SHAPE_SHORT) || trace.contains(Trace::SHAPE_MID));
for rule in trace.names() {
    println!("exercised: {rule}");
}
```

## Capabilities and Limits

- **Stream contract**: Standard LZO1X streams terminated by the 3-byte `11 00 00` end marker, with maximum back-reference distance `0xBFFF` (49,151 bytes) and maximum match length `2048` bytes per token. Covers literal runs and all five LZO1X match shapes (2-byte pair matches after 1–3 trailing literals, 3-byte after-run matches after 4+ literals, short, mid, and far matches); see the crate rustdoc for the full token grammar.
- **Bounded working memory**: `Encoder` allocates a fixed `448 KiB` cyclic match finder (`head2`, `head3`, and `prev3` tables) regardless of input length, plus small scratch candidate vectors. Inputs of 0–3 bytes take a direct path without allocating match-finder tables in the free functions.
- **Allocation semantics**: Convenience functions (`encode_lzo1x_999`, `encode_lzo1x_999_traced`, `Encoder::new`, `Encoder::encode`, `Encoder::encode_traced`) panic on allocation failure. Fallible APIs (`try_encode_lzo1x_999`, `try_encode_lzo1x_999_traced`, `encode_lzo1x_999_into`, `Encoder::try_new`, `Encoder::try_encode`, `Encoder::try_encode_traced`, `Encoder::encode_into`, `Encoder::try_encode_into`, `Encoder::encode_traced_into`) return `Err(Error::Alloc)`.
- **Portability**: Zero dependencies, `#![forbid(unsafe_code)]`, and CI-verified on host targets, `no_std` bare-metal (`thumbv7em-none-eabi`), and WebAssembly (`wasm32-unknown-unknown` with and without `std`).

## License

Dual-licensed under either:

- MIT license ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
