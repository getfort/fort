//! Fort's own licence files as fixtures (SPA-655).

use std::path::Path;

use super::write;

/// Fort's own licence files as fixtures: each of [`xtask::release::licence::FILES`] at the root of
/// `root` and in its probe image's folder, with the text the release checks look for.
pub fn licences(root: &Path) {
    for (file, text) in LICENCES {
        write(root, file, text);
        write(root, &format!("examples/probe/{file}"), text);
    }
}

pub const LICENCES: [(&str, &str); 3] = [
    (
        "LICENSE",
        "Required Notice: Copyright Mahmoud Nashef (https://getfort.io)\n\n# PolyForm Noncommercial License 1.0.0\n",
    ),
    (
        "LICENSE-TRIAL",
        "Required Notice: Copyright Mahmoud Nashef (https://getfort.io)\n\n# PolyForm Free Trial License 1.0.0\n",
    ),
    ("COMMERCIAL-LICENSE.md", "# Commercial licence\n"),
];
