//! What a short hostile mail can make a recipient allocate (review of pull
//! request #4, objection 1). Every count here is measured by an
//! instrumented global allocator, so this file holds one test: the
//! allocator's totals are shared by every thread of the binary.
//!
//! Before the fix, the first case requested about 12.8 GB (Linux allowed
//! it; a system that commits memory would have ended the process), the
//! second about 1 GB, and the attachment case 256 MiB.

use std::alloc::System;

use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_crypto::{SeededRng, attach, body, pad};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const MIB: usize = 1 << 20;

/// Bytes requested inside `f`: new allocations plus every growth by
/// realloc (the allocator counts both in `bytes_allocated`).
fn requested<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let region = Region::new(GLOBAL);
    let out = f();
    (out, region.change().bytes_allocated)
}

/// A message plaintext of `n` bytes as a short sealed body would carry it:
/// compressed, padded, then (after decryption) unpadded and decompressed
/// within `max_message_bytes`. Returns the padded length and the
/// plaintext.
fn through_the_body(plain: &[u8], limits: &Limits) -> (usize, Vec<u8>) {
    let p = body::encode_payload(plain, true).unwrap();
    let padded = pad::pad_padme(&p, limits.min_padded_body);
    let unpadded = pad::unpad(&padded).unwrap();
    let sm = body::decode_payload(unpadded, limits.max_message_bytes).unwrap();
    (padded.len(), sm)
}

#[test]
fn short_hostile_mail_cannot_make_the_recipient_allocate_much() {
    let limits = Limits::default();
    let n = limits.max_message_bytes;

    // 1. Sixteen nested array headers, each claiming nearly all the bytes
    //    left, then a break byte: the review's 1040-byte sealed body.
    let mut plain = Vec::with_capacity(n);
    for k in 0..16u32 {
        plain.push(0x9a);
        plain.extend_from_slice(&((n as u32) - 5 * (k + 1)).to_be_bytes());
    }
    plain.resize(n, 0xff);
    let (padded, sm) = through_the_body(&plain, &limits);
    drop(plain);
    assert_eq!(padded, limits.min_padded_body, "a short mail");
    let (res, bytes) = requested(|| SignedObject::decode_message(&sm, &limits));
    assert!(res.is_err());
    assert!(
        bytes < MIB,
        "claimed counts made the decoder request {bytes} bytes"
    );
    drop(sm);

    // 2. One array of a byte-sized item per byte: real items, not claims.
    //    The decode stops at its item budget.
    let mut plain = Vec::with_capacity(n);
    plain.push(0x9a);
    plain.extend_from_slice(&((n - 5) as u32).to_be_bytes());
    plain.resize(n, 0x00);
    let (padded, sm) = through_the_body(&plain, &limits);
    drop(plain);
    assert!(padded <= 4 * limits.min_padded_body, "a short mail");
    let (res, bytes) = requested(|| SignedObject::decode_message(&sm, &limits));
    assert!(res.is_err());
    assert!(
        bytes <= 2 * n,
        "one-byte items made the decoder request {bytes} bytes"
    );
    drop(sm);

    // 3. The whole body path of case 2, decompression included, stays
    //    within a small multiple of the message limit.
    let mut plain = Vec::with_capacity(n);
    plain.push(0x9a);
    plain.extend_from_slice(&((n - 5) as u32).to_be_bytes());
    plain.resize(n, 0x00);
    let p = body::encode_payload(&plain, true).unwrap();
    drop(plain);
    let ((), bytes) = requested(|| {
        let sm = body::decode_payload(&p, limits.max_message_bytes).unwrap();
        assert!(SignedObject::decode_message(&sm, &limits).is_err());
    });
    assert!(
        bytes <= 4 * n,
        "the body path requested {bytes} bytes for a {}-byte payload",
        p.len()
    );

    // 4. An attachment whose signed size is the message limit but whose
    //    compressed content is larger: decompression stops at the limit.
    let mut rng = SeededRng::from_u64(4);
    let data = vec![0u8; n + MIB];
    let mut enc = attach::encrypt(&mut rng, "z", "text/plain", &data, 64 * 1024, true).unwrap();
    drop(data);
    assert!(enc.chunks.iter().map(Vec::len).sum::<usize>() < 64 * 1024);
    enc.reference.size = n as u64;
    let (res, bytes) = requested(|| attach::decrypt(&enc.reference, &enc.chunks, &limits));
    assert!(res.is_err());
    assert!(bytes <= 3 * n, "the attachment requested {bytes} bytes");
    // A signed size over the limit is refused before any work.
    enc.reference.size = 256 * MIB as u64;
    let (res, bytes) = requested(|| attach::decrypt(&enc.reference, &enc.chunks, &limits));
    assert!(res.is_err());
    assert!(bytes < MIB, "a refused attachment requested {bytes} bytes");
    drop(enc);

    // 5. One text string of combining marks (second look at the pull
    //    request): a starter, then U+0301 to the message limit, as NFC
    //    ("b") and not ("a"), and as runs of 1000 after their own
    //    starters. The NFC check buffered each run: about 500 MB from a
    //    2.4 KB mail. Text must now be stream-safe, so these are refused
    //    before that check.
    let acute = [0xcc, 0x81];
    // A text string of about `len` bytes: `starter` and `run` marks, again
    // and again.
    let text_of = |starter: u8, run: usize, len: usize| {
        let per = 1 + 2 * run;
        let count = (len - 5) / per;
        // One starter and its run, then that unit `count` times, built by
        // `repeat`: byte by byte, an unoptimised build spends seconds here.
        let mut unit = vec![starter];
        unit.extend_from_slice(&acute.repeat(run));
        let mut b = Vec::with_capacity(n);
        b.push(0x7a);
        b.extend_from_slice(&((count * per) as u32).to_be_bytes());
        b.extend_from_slice(&unit.repeat(count));
        b
    };
    let text = |starter: u8, run: usize| text_of(starter, run, n);
    let one_run = (n - 6) / 2;
    for (what, plain) in [
        ("one NFC run", text(b'b', one_run)),
        ("one non-NFC run", text(b'a', one_run)),
        ("runs of 1000", text(b'b', 1000)),
    ] {
        let (padded, sm) = through_the_body(&plain, &limits);
        drop(plain);
        assert!(padded <= 4 * limits.min_padded_body, "{what}: a short mail");
        let (res, bytes) = requested(|| SignedObject::decode_message(&sm, &limits));
        assert!(bytes < MIB, "{what}: the decoder requested {bytes} bytes");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("non-starters"), "{what}: refused as {err}");
        drop(sm);
    }
    // Stream-safe runs of 30 are accepted text, and the NFC check stays
    // small: the decoder requests about one copy of the text. The checks
    // read all of an accepted text, which takes an unoptimised build some
    // seconds at the message limit, so CI reads 2 MiB and the slow suite
    // the limit: what is requested grows with the text either way.
    let len = if cfg!(feature = "slow-tests") {
        n
    } else {
        2 * MIB
    };
    let plain = text_of(b'b', mm_core::cbor::MAX_NONSTARTERS, len);
    let (_, sm) = through_the_body(&plain, &limits);
    drop(plain);
    let (res, bytes) = requested(|| SignedObject::decode_message(&sm, &limits));
    assert!(res.is_err(), "text is no SignedObject");
    assert!(
        bytes <= 2 * len,
        "stream-safe text made the decoder request {bytes} bytes"
    );
}
