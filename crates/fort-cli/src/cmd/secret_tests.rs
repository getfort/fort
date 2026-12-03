use std::ops::Range;

use prost::bytes::Bytes;
use zeroize::Zeroizing;

use super::{CHUNK, Chunks};

/// A message of the stream: a field's chunk, or the header (field 0, no bytes).
type Msg = (i32, Bytes);

fn chunk(field: i32, bytes: Bytes) -> Msg {
    (field, bytes)
}

fn inside(b: &Bytes, range: &Range<usize>) -> bool {
    let start = b.as_ptr() as usize;
    !b.is_empty() && range.contains(&start) && start + b.len() <= range.end
}

#[test]
fn prv_004_secret_chunks_are_views_of_the_wiped_buffer() {
    // contract: PRV-004
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let small = b"0123456789".to_vec();
    let heap = |v: &Vec<u8>| {
        let r = v.as_ptr_range();
        r.start as usize..r.end as usize
    };
    let ranges = [heap(&big), heap(&small)];
    let values = [big.clone(), small.clone()];
    let fields = vec![(1, Zeroizing::new(big)), (2, Zeroizing::new(small))];
    let stream = Chunks::new((0, Bytes::new()), fields, chunk);
    let buffers = stream.buffers();
    let retry = stream.clone();
    let sent: Vec<Msg> = stream.collect();
    assert_eq!(sent.first(), Some(&(0, Bytes::new())), "the header first");
    let parts: Vec<Msg> = sent.into_iter().skip(1).collect();
    assert_eq!(
        parts.len(),
        4,
        "three chunks of the 40,000 bytes, one of the 10"
    );
    for (n, (want_field, range)) in [1, 2].iter().zip(&ranges).enumerate() {
        let mine: Vec<&Bytes> = parts
            .iter()
            .filter(|(f, _)| f == want_field)
            .map(|(_, b)| b)
            .collect();
        assert!(
            mine.iter().all(|b| b.len() <= CHUNK && inside(b, range)),
            "not copies"
        );
        let joined: Vec<u8> = mine.iter().flat_map(|b| b.iter().copied()).collect();
        assert_eq!(joined, values[n], "field {want_field} in order");
    }
    let again: Vec<Msg> = retry.skip(1).collect();
    assert!(
        again
            .iter()
            .all(|(f, b)| inside(b, &ranges[usize::from(*f == 2)]))
    );
    drop((parts, again));
    assert!(
        buffers.iter().all(|w| w.upgrade().is_none()),
        "every buffer dropped, so wiped"
    );
}
