use super::*;
fn frame(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0, 0, 0];
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
    out
}
#[test]
fn startup_mux_complete_or_refused() {
    let mut bytes = frame(1, b"one\n");
    bytes.extend(frame(2, b"two\n"));
    for fragment in 1..=bytes.len() {
        let mut decoder = MuxDecoder::new();
        for p in bytes.chunks(fragment) {
            decoder.push(p).unwrap();
        }
        let out = decoder.finish().unwrap();
        assert_eq!(out.parts(), (&b"one\n"[..], &b"two\n"[..]));
    }
    for tag in [0, 3, 4, 255] {
        assert!(
            MuxDecoder::new()
                .push(&frame(tag, b"not tool output"))
                .is_err()
        );
    }
    for len in 1..bytes.len() {
        if len == 12 {
            continue;
        }
        let mut d = MuxDecoder::new();
        d.push(&bytes[..len]).unwrap();
        assert!(d.finish().is_err());
    }
    let mut reserved = frame(1, b"x");
    reserved[1] = 1;
    assert!(MuxDecoder::new().push(&reserved).is_err());
    assert!(MuxDecoder::new().push(&[1, 0, 0, 0, 0, 1, 0, 1]).is_err());
    let mut flood = MuxDecoder::new();
    for _ in 0..1024 {
        flood.push(&frame(1, &[])).unwrap();
    }
    assert!(flood.push(&frame(1, &[])).is_err());
}
