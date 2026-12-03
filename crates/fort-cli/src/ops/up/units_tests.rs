//! S17's reading of the Docker packages' holds from dpkg (SPA-642).

use super::docker_holds;

fn holds(out: &str) -> Vec<(String, bool)> {
    docker_holds(out).unwrap()
}

#[test]
fn a_held_package_reads_as_held() {
    assert_eq!(
        holds("docker-ce hold installed\ncontainerd.io hold installed\n"),
        [
            ("docker-ce".to_owned(), true),
            ("containerd.io".to_owned(), true)
        ]
    );
}

#[test]
fn a_package_not_held_reads_as_not_held() {
    assert_eq!(
        holds("docker.io install installed\ncontainerd deinstall installed\n"),
        [
            ("docker.io".to_owned(), false),
            ("containerd".to_owned(), false)
        ]
    );
}

#[test]
fn packages_that_are_not_installed_are_left_out() {
    // A removed package keeps its configuration files; a purged one is only known.
    let out = "docker-ce hold installed\ncontainerd.io deinstall config-files\n\
               docker.io purge not-installed\ncontainerd unknown not-installed\n";
    assert_eq!(holds(out), [("docker-ce".to_owned(), true)]);
    assert!(holds("").is_empty());
}

#[test]
fn malformed_output_is_an_error_never_not_held() {
    for out in [
        // An empty selection state.
        "docker-ce  installed\n",
        // One dpkg does not define.
        "docker-ce held installed\n",
        "docker-ce HOLD installed\n",
        // An empty or unknown package state is not "not installed".
        "docker-ce hold \n",
        "docker-ce hold Installed\n",
        // Fields missing or extra.
        "docker-ce installed\n",
        "docker-ce\n",
        "docker-ce hold installed extra\n",
        // A package that was not asked about.
        "podman hold installed\n",
        // One good line does not excuse a bad one.
        "docker-ce hold installed\ncontainerd.io  installed\n",
    ] {
        assert!(docker_holds(out).is_err(), "{out:?}");
    }
}
