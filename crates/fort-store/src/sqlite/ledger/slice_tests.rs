use super::seek_bounds;

const OPEN: (i64, i64) = (i64::MIN, i64::MAX);

#[test]
fn seek_bounds_start_at_the_cursor() {
    // No cursor: the sentinels leave `from`/`to` as they are.
    assert_eq!(seek_bounds(OPEN.0, OPEN.1, i64::MIN, false), OPEN);
    assert_eq!(seek_bounds(OPEN.0, OPEN.1, i64::MAX, true), OPEN);
    assert_eq!(seek_bounds(10, 20, i64::MIN, false), (10, 20));
    assert_eq!(seek_bounds(10, 20, i64::MAX, true), (10, 20));
    // A cursor inside the window narrows the side the page moves from; the cursor's own
    // timestamp stays in (other streams' rows may share it).
    assert_eq!(seek_bounds(10, 20, 15, false), (15, 20));
    assert_eq!(seek_bounds(10, 20, 15, true), (10, 16));
    // A cursor outside the window leaves the window (`to` stays exclusive).
    assert_eq!(seek_bounds(10, 20, 5, false), (10, 20));
    assert_eq!(seek_bounds(10, 20, 25, true), (10, 20));
    assert_eq!(seek_bounds(10, 20, 19, true), (10, 20));
}
