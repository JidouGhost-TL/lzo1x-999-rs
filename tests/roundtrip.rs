use lzo1x_999::{
    encode_lzo1x_999, encode_lzo1x_999_into, encode_lzo1x_999_traced, try_encode_lzo1x_999,
    try_encode_lzo1x_999_traced, Encoder, Trace, MAX_DISTANCE, MAX_MATCH_LEN,
};

/// Strict clean-room LZO1X decoder used to verify every encoded stream round-trips
/// byte-for-byte and consumes the entire input without trailing bytes.
fn decode_lzo1x(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut ip = 0usize;
    let mut out = Vec::new();

    let next_u8 = |ip: &mut usize| -> Result<u8, String> {
        let b = *src
            .get(*ip)
            .ok_or_else(|| format!("unexpected EOF at offset {}", *ip))?;
        *ip += 1;
        Ok(b)
    };

    let read_ext = |ip: &mut usize, base: usize| -> Result<usize, String> {
        let mut total = base;
        loop {
            let b = next_u8(ip)?;
            if b == 0 {
                total = total
                    .checked_add(255)
                    .ok_or_else(|| "extended length overflow".to_string())?;
            } else {
                total = total
                    .checked_add(usize::from(b))
                    .ok_or_else(|| "extended length overflow".to_string())?;
                return Ok(total);
            }
        }
    };

    let copy_lits = |ip: &mut usize, out: &mut Vec<u8>, count: usize| -> Result<(), String> {
        let end = ip
            .checked_add(count)
            .ok_or_else(|| "literal length overflow".to_string())?;
        let slice = src
            .get(*ip..end)
            .ok_or_else(|| format!("truncated literal run of {count} at offset {}", *ip))?;
        out.extend_from_slice(slice);
        *ip = end;
        Ok(())
    };

    let copy_match = |out: &mut Vec<u8>, dist: usize, len: usize| -> Result<(), String> {
        if dist == 0 || dist > out.len() {
            return Err(format!(
                "invalid match distance {dist} at output len {}",
                out.len()
            ));
        }
        for _ in 0..len {
            let b = out[out.len() - dist];
            out.push(b);
        }
        Ok(())
    };

    // State tracks how many literals preceded the next token:
    // 0: match just ended with 0 trailing literals (next t < 16 is a literal run of 4+)
    // 1: after a literal run of 4+ bytes (next t < 16 is a 3-byte after-run match)
    // 2: after 1..=3 trailing literals (next t < 16 is a 2-byte pair match)
    let mut state: u8 = 0;

    let first = next_u8(&mut ip)?;
    let mut t: u8;
    if first > 17 {
        let count = usize::from(first - 17);
        copy_lits(&mut ip, &mut out, count)?;
        state = if count < 4 { 2 } else { 1 };
        t = next_u8(&mut ip)?;
    } else {
        t = first;
    }

    loop {
        if t < 16 {
            match state {
                0 => {
                    let count = if t == 0 {
                        read_ext(&mut ip, 18)?
                    } else {
                        usize::from(t) + 3
                    };
                    copy_lits(&mut ip, &mut out, count)?;
                    state = 1;
                    t = next_u8(&mut ip)?;
                    continue;
                }
                1 => {
                    // 3-byte match after a 4+ literal run (distance 0x801..=0xC00).
                    let b1 = next_u8(&mut ip)?;
                    let dist = 0x801 + usize::from(t >> 2) + (usize::from(b1) << 2);
                    copy_match(&mut out, dist, 3)?;
                    let trail = usize::from(t & 3);
                    if trail > 0 {
                        copy_lits(&mut ip, &mut out, trail)?;
                        state = 2;
                    } else {
                        state = 0;
                    }
                    t = next_u8(&mut ip)?;
                    continue;
                }
                2 => {
                    // 2-byte pair match after 1..=3 trailing literals (distance 1..=0x400).
                    let b1 = next_u8(&mut ip)?;
                    let dist = 1 + usize::from(t >> 2) + (usize::from(b1) << 2);
                    copy_match(&mut out, dist, 2)?;
                    let trail = usize::from(t & 3);
                    if trail > 0 {
                        copy_lits(&mut ip, &mut out, trail)?;
                        state = 2;
                    } else {
                        state = 0;
                    }
                    t = next_u8(&mut ip)?;
                    continue;
                }
                _ => unreachable!(),
            }
        }

        let (dist, len, trail) = if t >= 64 {
            let b1 = next_u8(&mut ip)?;
            let len = usize::from(t >> 5) + 1;
            let dist = 1 + usize::from((t >> 2) & 7) + (usize::from(b1) << 3);
            let trail = usize::from(t & 3);
            (dist, len, trail)
        } else if t >= 32 {
            let x = usize::from(t & 31);
            let len = if x == 0 {
                read_ext(&mut ip, 31)? + 2
            } else {
                x + 2
            };
            let b0 = next_u8(&mut ip)?;
            let b1 = next_u8(&mut ip)?;
            let dist = 1 + usize::from(b0 >> 2) + (usize::from(b1) << 6);
            let trail = usize::from(b0 & 3);
            (dist, len, trail)
        } else {
            // 16 <= t < 32: far match or EOF marker.
            let hi = usize::from(t & 8) << 11;
            let x = usize::from(t & 7);
            let len = if x == 0 {
                read_ext(&mut ip, 7)? + 2
            } else {
                x + 2
            };
            let b0 = next_u8(&mut ip)?;
            let b1 = next_u8(&mut ip)?;
            let d_off = hi + usize::from(b0 >> 2) + (usize::from(b1) << 6);
            let trail = usize::from(b0 & 3);
            if d_off == 0 {
                if trail != 0 {
                    return Err("EOF marker has non-zero trailing literal count".to_string());
                }
                if ip != src.len() {
                    return Err(format!(
                        "trailing bytes after EOF marker: consumed {ip} of {}",
                        src.len()
                    ));
                }
                return Ok(out);
            }
            (0x4000 + d_off, len, trail)
        };

        copy_match(&mut out, dist, len)?;
        if trail > 0 {
            copy_lits(&mut ip, &mut out, trail)?;
            state = 2;
        } else {
            state = 0;
        }
        t = next_u8(&mut ip)?;
    }
}

fn xorshift32(state: &mut u32) -> u32 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x
}

fn synthetic_random(len: usize, mut seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push((xorshift32(&mut seed) >> 16) as u8);
    }
    out
}

fn synthetic_mixed(n: usize, mut seed: u32) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(n);
    while v.len() < n {
        let r = xorshift32(&mut seed);
        if v.len() > 4 && r % 3 != 0 {
            let dist = 1 + (xorshift32(&mut seed) as usize) % v.len().min(0xC000);
            let len =
                2 + (xorshift32(&mut seed) as usize) % [6, 40, 400, 3000][(r as usize >> 8) % 4];
            for _ in 0..len {
                v.push(v[v.len() - dist]);
            }
        } else {
            for _ in 0..1 + (r as usize >> 4) % 30 {
                v.push(xorshift32(&mut seed) as u8 & [0x03, 0x0F, 0xFF][(r as usize >> 12) % 3]);
            }
        }
    }
    v.truncate(n);
    v
}

fn assert_roundtrip(data: &[u8]) -> (Vec<u8>, Trace) {
    let (encoded, trace) = encode_lzo1x_999_traced(data);
    assert_eq!(encode_lzo1x_999(data), encoded);
    assert_eq!(try_encode_lzo1x_999(data).unwrap(), encoded);
    assert_eq!(
        try_encode_lzo1x_999_traced(data).unwrap(),
        (encoded.clone(), trace)
    );
    let mut into_buf = Vec::new();
    let into_trace = encode_lzo1x_999_into(data, &mut into_buf).unwrap();
    assert_eq!(into_buf, encoded);
    assert_eq!(into_trace, trace);

    let decoded = decode_lzo1x(&encoded).expect("encoded stream must decode cleanly");
    assert_eq!(decoded, data);
    (encoded, trace)
}

#[test]
fn empty_and_tiny_inputs() {
    let (s0, _) = assert_roundtrip(&[]);
    assert_eq!(s0, [0x11, 0x00, 0x00]);

    let (s1, _) = assert_roundtrip(&[0x42]);
    assert_eq!(s1, [0x12, 0x42, 0x11, 0x00, 0x00]);

    for n in 2..=32 {
        let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
        assert_roundtrip(&data);
    }
}

#[test]
fn literal_run_length_boundaries() {
    // Exercise 1..=3, 4..=18, 19+, 238, 239 (first-literal-run threshold),
    // and extended literal lengths crossing 255 and 510.
    for &n in &[
        17, 18, 19, 237, 238, 239, 240, 272, 273, 274, 528, 529, 1024,
    ] {
        let data = synthetic_random(n, 0x1234_5678 ^ n as u32);
        assert_roundtrip(&data);
    }
}

#[test]
fn huge_rle_and_periodic_runs() {
    let rle_5k = vec![0x5Au8; 5_000];
    let (enc, trace) = assert_roundtrip(&rle_5k);
    assert!(
        enc.len() < 40,
        "expected compact RLE encoding, got {} bytes",
        enc.len()
    );
    assert!(trace.contains(Trace::MAX_LENGTH));

    let zeros_100k = vec![0u8; 100_000];
    let (enc_z, trace_z) = assert_roundtrip(&zeros_100k);
    assert!(enc_z.len() < 700, "got {} bytes", enc_z.len());
    assert!(trace_z.contains(Trace::MAX_LENGTH));

    for period in [2usize, 3, 5, 7, 16] {
        let data: Vec<u8> = (0..12_000)
            .map(|i| ((i % period) as u8).wrapping_mul(29))
            .collect();
        assert_roundtrip(&data);
    }
}

#[test]
fn high_entropy_random_inputs() {
    for &n in &[1_024, 16_384, 65_536] {
        let data = synthetic_random(n, 0xDEAD_BEEF ^ n as u32);
        assert_roundtrip(&data);
    }
}

#[test]
fn distance_class_boundaries() {
    // Place a distinctive 16-byte marker at offset 0 and again at exact distance `dist`
    // separated by pseudorandom filler, covering every distance boundary including
    // MAX_DISTANCE (0xBFFF) and MAX_DISTANCE + 1 (0xC000).
    let marker: Vec<u8> = (0..16).map(|i| 0xA0 + i).collect();
    for &dist in &[
        0x400usize,
        0x401,
        0x800,
        0x801,
        0xC00,
        0xC01,
        0x4000,
        0x4001,
        MAX_DISTANCE - 1,
        MAX_DISTANCE,
        MAX_DISTANCE + 1,
    ] {
        let mut data = synthetic_random(dist + 64, 0xCAFE_BABE ^ dist as u32);
        data[0..16].copy_from_slice(&marker);
        data[dist..dist + 16].copy_from_slice(&marker);
        let (_, trace) = assert_roundtrip(&data);
        if dist == MAX_DISTANCE {
            assert!(
                trace.contains(Trace::SHAPE_FAR),
                "expected far match at MAX_DISTANCE"
            );
        }
    }
}

#[test]
fn max_match_length_boundaries() {
    for &len in &[
        2usize,
        3,
        8,
        9,
        10,
        33,
        34,
        255,
        256,
        MAX_MATCH_LEN - 1,
        MAX_MATCH_LEN,
        MAX_MATCH_LEN + 1,
        MAX_MATCH_LEN * 2 + 17,
    ] {
        let block = synthetic_random(len, 0x0BAD_F00D ^ len as u32);
        let mut data = Vec::with_capacity(len * 2);
        data.extend_from_slice(&block);
        data.extend_from_slice(&block);
        assert_roundtrip(&data);
    }
}

#[test]
fn mixed_streams_roundtrip_and_exercise_shapes() {
    let mut combined_trace = 0u32;
    for (i, n) in [3usize, 18, 19, 239, 2049, 20_000, 70_000, 200_000]
        .into_iter()
        .enumerate()
    {
        let d = synthetic_mixed(n, 0x9E37_79B9 ^ i as u32);
        let (_, trace) = assert_roundtrip(&d);
        combined_trace |= trace.bits();
    }
    let trace = Trace(combined_trace);
    for required in [
        Trace::SHAPE_PAIR,
        Trace::SHAPE_AFTER_RUN,
        Trace::SHAPE_SHORT,
        Trace::SHAPE_MID,
        Trace::SHAPE_FAR,
        Trace::DEFER_ONE,
        Trace::DEFER_TWO,
        Trace::LONG_RUN,
        Trace::MAX_LENGTH,
    ] {
        assert!(
            trace.contains(required),
            "expected trace bit {required:#x} to be exercised; got {:?}",
            trace.names().collect::<Vec<_>>()
        );
    }
}

#[test]
fn chain_limit_is_handled_cleanly() {
    // Many occurrences of the same 3-byte prefix separated by pseudorandom bytes
    // within the 0xBFFF window so the encoder lands on "ABC" and walks all 4096
    // hash-chain entries.
    let mut seed = 0x1357_9BDFu32;
    let mut data = Vec::with_capacity(23_000);
    for _ in 0..4500 {
        data.extend_from_slice(b"ABC");
        let r = xorshift32(&mut seed);
        data.push((r & 0xFF) as u8);
        data.push(((r >> 8) & 0xFF) as u8);
    }
    let (_, trace) = assert_roundtrip(&data);
    assert!(trace.contains(Trace::CHAIN_LIMIT));
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[test]
fn cyclic_window_wraparound_over_64kib() {
    // Exercise multiple full 64 KiB cyclic window wraps with explicit matches
    // spanning across the 65,536 and 131,072 boundaries at exact MAX_DISTANCE.
    let mut data = synthetic_mixed(160_000, 0xABCD_1234);
    let marker: Vec<u8> = (0..32).map(|i| 0xC0 + i).collect();
    data[20_000..20_032].copy_from_slice(&marker);
    data[20_000 + MAX_DISTANCE..20_000 + MAX_DISTANCE + 32].copy_from_slice(&marker);
    data[65_520..65_552].copy_from_slice(&marker);
    data[65_520 + MAX_DISTANCE..65_520 + MAX_DISTANCE + 32].copy_from_slice(&marker);
    data[131_050..131_082].copy_from_slice(&marker);

    let (enc, trace) = assert_roundtrip(&data);
    assert_eq!(enc.len(), 4003);
    assert_eq!(fnv1a64(&enc), 0xa86f_e503_b1e9_266f);
    assert_eq!(trace.bits(), 0x0000_fecb);
}

#[test]
fn encoder_batch_reuse_and_try_encode_into() {
    let mut encoder = Encoder::try_new().unwrap();
    let mut reusable_buf = Vec::new();

    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x42],
        vec![1, 2],
        vec![1, 2, 3],
        b"ABCDABCDABCDABCDABCD".to_vec(),
        vec![0x5Au8; 5_000],
        synthetic_random(4_096, 0x1111_2222),
        synthetic_mixed(20_000, 0x9E37_79B9),
        synthetic_mixed(80_000, 0x5555_AAAA),
        // Repeat an earlier input to ensure no cross-stream history leaks.
        b"ABCDABCDABCDABCDABCD".to_vec(),
        synthetic_mixed(4_096, 0x9E37_79B9),
        synthetic_random(70_000, 0xDEAD_BEEF),
    ];

    for input in &inputs {
        let (expected, expected_trace) = encode_lzo1x_999_traced(input);

        // `encode` / `try_encode`
        assert_eq!(encoder.encode(input), expected);
        assert_eq!(encoder.try_encode(input).unwrap(), expected);

        // `encode_traced` / `try_encode_traced`
        assert_eq!(
            encoder.encode_traced(input),
            (expected.clone(), expected_trace)
        );
        assert_eq!(
            encoder.try_encode_traced(input).unwrap(),
            (expected.clone(), expected_trace)
        );

        // `encode_into` preserves prefix
        reusable_buf.clear();
        reusable_buf.extend_from_slice(&[0xDE, 0xAD]);
        encoder.encode_into(input, &mut reusable_buf).unwrap();
        assert_eq!(&reusable_buf[..2], &[0xDE, 0xAD]);
        assert_eq!(&reusable_buf[2..], expected.as_slice());

        // `try_encode_into` preserves prefix
        reusable_buf.clear();
        reusable_buf.extend_from_slice(&[0xBE, 0xEF]);
        encoder.try_encode_into(input, &mut reusable_buf).unwrap();
        assert_eq!(&reusable_buf[..2], &[0xBE, 0xEF]);
        assert_eq!(&reusable_buf[2..], expected.as_slice());

        // `encode_traced_into`
        reusable_buf.clear();
        let trace = encoder
            .encode_traced_into(input, &mut reusable_buf)
            .unwrap();
        assert_eq!(reusable_buf, expected);
        assert_eq!(trace, expected_trace);

        let decoded = decode_lzo1x(&expected).expect("reused encoder stream must decode");
        assert_eq!(decoded, *input);
    }
}

#[test]
fn reference_fingerprints_match_byte_for_byte() {
    let mut encoder = Encoder::new();

    let cases: [(&str, Vec<u8>, usize, u64, u32); 10] = [
        ("empty", vec![], 3, 0x5b3b_4718_b5a7_1bbc, 0x0000_0000),
        ("one", vec![0x42], 5, 0x7711_73d0_c055_cfcc, 0x0000_0000),
        (
            "rle_5k",
            vec![0x5Au8; 5_000],
            34,
            0x480e_6a9c_a10f_3177,
            0x0000_2200,
        ),
        (
            "zeros_100k",
            vec![0u8; 100_000],
            543,
            0xb48b_ff96_fa8c_548e,
            0x0000_2200,
        ),
        (
            "rand_64k",
            synthetic_random(65_536, 0xDEAD_BEEF ^ 65_536),
            65_802,
            0xf9a6_62f0_b2cf_e404,
            0x0000_9c00,
        ),
        (
            "rand_150k",
            synthetic_random(150_000, 0x1234_5678),
            150_605,
            0x0fcc_da1b_2d07_8aaf,
            0x0000_9c00,
        ),
        (
            "mixed_20000",
            synthetic_mixed(20_000, 0x9E37_79B9 ^ 5),
            575,
            0xf57e_a400_c2ac_d5d4,
            0x0000_f60b,
        ),
        (
            "mixed_70000",
            synthetic_mixed(70_000, 0x9E37_79B9 ^ 6),
            1_625,
            0xa669_45f6_3b06_f5da,
            0x0000_fe2b,
        ),
        (
            "mixed_200000",
            synthetic_mixed(200_000, 0x9E37_79B9 ^ 7),
            6_009,
            0xb636_1a62_0031_3d23,
            0x0000_feab,
        ),
        (
            "mixed_300000",
            synthetic_mixed(300_000, 0x9E37_79B9 ^ 8),
            7_485,
            0x51fd_1bb6_0a7d_54a2,
            0x0000_ff2b,
        ),
    ];

    for (name, input, exp_len, exp_hash, exp_trace) in &cases {
        let (enc, trace) = encoder.encode_traced(input);
        assert_eq!(enc.len(), *exp_len, "{name}: length mismatch");
        assert_eq!(fnv1a64(&enc), *exp_hash, "{name}: hash mismatch");
        assert_eq!(trace.bits(), *exp_trace, "{name}: trace mismatch");
        assert_eq!(
            decode_lzo1x(&enc).unwrap(),
            *input,
            "{name}: decode mismatch"
        );
    }
}
