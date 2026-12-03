# SecLists common-password blocklist (vendored data)

Fort's local-password policy (design/18 §2, AUTH-018) rejects a permanent password that is on
this offline list. The list is data only: `crates/fort-authn/src/local/blocklist.rs` embeds it at
build time with `include_str!`, and nothing downloads it at run time (ARC-006).

- **Project:** SecLists, https://github.com/danielmiessler/SecLists, MIT licence (`LICENSE` here,
  copied unchanged from the same commit).
- **Commit:** `3d8aaab2cb57eeb945cb20d91dbb65afe66cc27d`
- **Source file:** `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`
- **Source URL:** https://raw.githubusercontent.com/danielmiessler/SecLists/3d8aaab2cb57eeb945cb20d91dbb65afe66cc27d/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt
- **Source size and sha256:** 8,557,632 bytes,
  `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51`
- **Downloaded:** 2026-11-15, over HTTPS, into an empty directory outside the repository. The
  source was deleted after filtering; only `common-15.txt` is committed.

## Filter

Every source line, with its line ending removed, is kept when it decodes as UTF-8, contains no
control character (Unicode category `Cc`) and is 15 to 128 code points long. The kept lines are
deduplicated and sorted by code point, one per line, with `\n` endings. The 15-code-point floor is
the policy's minimum length, so shorter entries could never match. Folding (NFKC, then lowercase)
is not done here: `blocklist.rs` folds every entry when it loads, with the same function it applies
to the candidate password.

```
python3 -I filter_blocklist.py source.txt common-15.txt
```

where `filter_blocklist.py` is:

```python
import sys, unicodedata
src, out = sys.argv[1], sys.argv[2]
keep, bad = set(), 0
with open(src, "rb") as f:
    for raw in f:
        raw = raw.rstrip(b"\r\n")
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            bad += 1
            continue
        if any(unicodedata.category(c) == "Cc" for c in s):
            continue
        if 15 <= len(s) <= 128:
            keep.add(s)
lines = sorted(keep)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    f.write("".join(l + "\n" for l in lines))
print(len(lines), "entries;", bad, "undecodable lines skipped")
```

Result: 10,908 entries, 0 undecodable lines, 192,161 bytes.

- **`common-15.txt` sha256:** `8b53ba0f86311b36c33cf92dc6b123367f6590bc80fe3d0b37a79577630c964d`
  (also in `SHA256SUMS`, which a fort-authn test checks against the embedded bytes).
