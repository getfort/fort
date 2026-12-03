use proptest::prelude::*;

use super::{TarEntry, read, split_path, write};

fn one(path: &str, data: &[u8]) -> Vec<u8> {
    write([(path, data)]).unwrap()
}

#[test]
fn pol_001_header_fields_are_fixed() {
    // contract: POL-001 (design/01 §2.3 step 4)
    let tar = one("fort.yaml", b"kind: Bundle\n");
    assert_eq!(tar.len(), 512 + 512 + 1024);
    let h = &tar[..512];
    assert_eq!(&h[..9], b"fort.yaml");
    assert!(h[9..100].iter().all(|&b| b == 0));
    assert_eq!(&h[100..108], b"0000644\0");
    assert_eq!(&h[108..116], b"0000000\0");
    assert_eq!(&h[116..124], b"0000000\0");
    assert_eq!(&h[124..136], b"00000000015\0");
    assert_eq!(&h[136..148], b"00000000000\0");
    assert_eq!(h[156], b'0');
    assert!(h[157..257].iter().all(|&b| b == 0));
    assert_eq!(&h[257..263], b"ustar\0");
    assert_eq!(&h[263..265], b"00");
    assert!(h[265..512].iter().all(|&b| b == 0));
}

#[test]
fn pol_001_checksum_and_data_padding() {
    // contract: POL-001 (design/01 §2.3 step 4)
    let tar = one("fort.yaml", b"kind: Bundle\n");
    let h = &tar[..512];
    // The checksum is the byte sum with the field read as spaces, as 6 octal digits, NUL, space.
    let sum: u32 = h[..148]
        .iter()
        .chain(b"        ")
        .chain(&h[156..])
        .map(|&b| u32::from(b))
        .sum();
    assert_eq!(&h[148..156], format!("{sum:06o}\0 ").as_bytes());
    assert_eq!(&tar[512..525], b"kind: Bundle\n");
    assert!(tar[525..].iter().all(|&b| b == 0));
}

#[test]
fn pol_001_empty_file_has_no_data_block() {
    // contract: POL-001
    assert_eq!(one("fort.yaml", b"").len(), 512 + 1024);
    assert_eq!(write(std::iter::empty()).unwrap(), vec![0; 1024]);
}

#[test]
fn pol_001_long_paths_split_at_the_last_slash() {
    // contract: POL-001 (prefix ≤ 155, name ≤ 100, else E0304)
    assert_eq!(split_path("a/b.yaml"), Some(("", "a/b.yaml")));
    let dir = format!("projects/{}", "p".repeat(90));
    let long = format!("{dir}/agents/a.yaml");
    assert_eq!(
        split_path(&long),
        Some((format!("{dir}/agents").as_str(), "a.yaml"))
    );
    let tar = one(&long, b"x\n");
    assert_eq!(&tar[..6], b"a.yaml");
    assert_eq!(
        &tar[345..345 + dir.len() + 7],
        format!("{dir}/agents").as_bytes()
    );
    assert_eq!(read(&tar, 10).unwrap()[0].path, long.as_bytes());
    assert_eq!(split_path(&format!("p/{}", "n".repeat(101))), None);
    assert_eq!(split_path(&format!("{}/n", "p".repeat(156))), None);
    assert_eq!(split_path(&"n".repeat(101)), None);
    assert_eq!(split_path(&format!("{}/", "p".repeat(101))), None);
}

#[test]
fn pol_001_reader_refuses_what_a_canonical_tar_never_holds() {
    // contract: POL-001 (T-POL-001-e: pax headers, directories, truncation)
    let good = one("fort.yaml", b"x\n");
    let mut pax = good.clone();
    pax[156] = b'x';
    assert_eq!(read(&pax, 10), None);
    let mut dir = good.clone();
    dir[156] = b'5';
    assert_eq!(read(&dir, 10), None);
    assert_eq!(read(&good[..good.len() - 1024], 10), None, "no end block");
    assert_eq!(read(&good[..600], 10), None, "truncated data");
    let mut bad_size = good.clone();
    bad_size[124] = b'9';
    assert_eq!(read(&bad_size, 10), None);
    bad_size[124..136].fill(0);
    assert_eq!(read(&bad_size, 10), None);
    let mut huge = good.clone();
    huge[124..136].copy_from_slice(b"77777777777\0");
    assert_eq!(read(&huge, 10), None);
    assert_eq!(read(&good, 0), None, "entry limit");
    assert_eq!(read(&[], 10), None);
}

proptest! {
    #[test]
    fn pol_001_read_inverts_write(files in prop::collection::btree_map("[a-z0-9]{1,40}(/[a-z0-9._-]{1,60}){0,2}", prop::collection::vec(any::<u8>(), 0..1500), 0..6)) {
        // contract: POL-001
        let tar = write(files.iter().map(|(p, d)| (p.as_str(), d.as_slice()))).unwrap();
        prop_assert_eq!(tar.len() % 512, 0);
        let back = read(&tar, 10).unwrap();
        let want: Vec<TarEntry> = files
            .iter()
            .map(|(p, d)| TarEntry { path: p.clone().into_bytes(), data: d.clone() })
            .collect();
        prop_assert_eq!(back, want);
    }

    #[test]
    fn pol_001_reader_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        // contract: POL-001
        let _ = read(&bytes, 10);
    }
}
