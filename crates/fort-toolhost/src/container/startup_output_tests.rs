use super::{DockerError, StartupOutput};
#[test]
fn startup_output_checked_constructor() {
    let full = vec![b'x'; 65_536];
    let output = StartupOutput::try_from_parts(&full, &full).unwrap();
    assert_eq!(output.parts(), (full.as_slice(), full.as_slice()));
    for (a, b) in [(vec![0; 65_537], vec![]), (vec![], vec![0; 65_537])] {
        assert!(matches!(
            StartupOutput::try_from_parts(&a, &b),
            Err(DockerError::Failed)
        ));
    }
    let mut source = b"synthetic raw output".to_vec();
    let copy = StartupOutput::try_from_parts(&source, &[]).unwrap();
    source.fill(0);
    assert_eq!(copy.parts().0, b"synthetic raw output");
    assert!(!format!("{copy:?}").contains("synthetic raw"));
    assert!(
        StartupOutput::try_from_parts(&[], &[])
            .unwrap()
            .parts()
            .0
            .is_empty()
    );
}
