//! What `ops_008_one_operator_cert` may say about a private key that `openssl` cannot read, from
//! its DER alone (the coordinator's decision on #216, comment 7085606416).
//!
//! The VM's OpenSSL 3.0 rejects an Ed25519 PKCS#8 v2 key (OpenShell's JWT signing key), so the
//! key cannot be compared with the gateway CA's by its public half. Such a key still cannot be
//! the CA's private key if it is a different kind of key. It passes only if ALL of these hold:
//! the PEM label is exactly `PRIVATE KEY` (an `ENCRYPTED PRIVATE KEY` names its cipher, not its
//! key); the DER is an unencrypted PKCS#8 `PrivateKeyInfo`/`OneAsymmetricKey`, version 0 or 1;
//! its algorithm OID is a known key type; and that OID differs from the CA certificate's public
//! key algorithm. Anything else fails. Only the OID is ever reported, never key bytes (SEC-002).

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;

/// The key-type OIDs a PKCS#8 key may carry: RSA, RSA-PSS, DSA, EC, X25519, X448, Ed25519, Ed448.
const KEY_TYPES: [&str; 8] = [
    "1.2.840.113549.1.1.1",
    "1.2.840.113549.1.1.10",
    "1.2.840.10040.4.1",
    "1.2.840.10045.2.1",
    "1.3.101.110",
    "1.3.101.111",
    "1.3.101.112",
    "1.3.101.113",
];

/// One DER element: its tag, its content, and what follows it. Single-byte tags, definite lengths.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (len_bytes, rest) = rest.split_at(n);
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, rest)
    };
    (rest.len() >= len).then(|| {
        let (content, rest) = rest.split_at(len);
        (tag, content, rest)
    })
}

/// An OID's content bytes as its dotted form.
fn dotted(content: &[u8]) -> Option<String> {
    let (&first, rest) = content.split_first()?;
    let mut parts = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut value: u64 = 0;
    for (i, b) in rest.iter().enumerate() {
        value = value.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
        if b & 0x80 == 0 {
            parts.push(value);
            value = 0;
        } else if i + 1 == rest.len() {
            return None;
        }
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The OID that starts an `AlgorithmIdentifier` SEQUENCE's content.
fn algorithm_oid(identifier: &[u8]) -> Option<String> {
    let (tag, content, _) = element(identifier)?;
    (tag == OID).then(|| dotted(content)).flatten()
}

/// The `privateKeyAlgorithm` OID of an unencrypted PKCS#8 `PrivateKeyInfo` /
/// `OneAsymmetricKey` of version 0 or 1: `SEQUENCE { INTEGER, SEQUENCE { OID, .. }, OCTET STRING,
/// .. }`, with nothing after the outer SEQUENCE.
pub fn pkcs8_algorithm(der: &[u8]) -> Option<String> {
    let (tag, body, trailing) = element(der)?;
    if tag != SEQUENCE || !trailing.is_empty() {
        return None;
    }
    let (tag, version, rest) = element(body)?;
    if tag != INTEGER || !matches!(version, [0 | 1]) {
        return None;
    }
    let (tag, algorithm, rest) = element(rest)?;
    let (tag_key, _, _) = element(rest)?;
    (tag == SEQUENCE && tag_key == OCTET_STRING)
        .then(|| algorithm_oid(algorithm))
        .flatten()
}

/// The algorithm OID of a `SubjectPublicKeyInfo`: `SEQUENCE { SEQUENCE { OID, .. }, BIT STRING }`
/// (what `openssl x509 -pubkey` prints for the CA certificate).
pub fn spki_algorithm(der: &[u8]) -> Option<String> {
    let (tag, body, trailing) = element(der)?;
    if tag != SEQUENCE || !trailing.is_empty() {
        return None;
    }
    let (tag, algorithm, rest) = element(body)?;
    let (tag_key, _, _) = element(rest)?;
    (tag == SEQUENCE && tag_key == BIT_STRING)
        .then(|| algorithm_oid(algorithm))
        .flatten()
}

/// May a key block that `openssl` cannot read pass? `Ok` is its algorithm OID, to report;
/// `Err` is why not.
pub fn unreadable_key_oid(label: &str, der: &[u8], ca_oid: &str) -> Result<String, String> {
    if label != "PRIVATE KEY" {
        return Err(format!("its label is {label}, not PRIVATE KEY"));
    }
    let oid = pkcs8_algorithm(der)
        .ok_or("it is not an unencrypted PKCS#8 key of version 0 or 1".to_owned())?;
    if !KEY_TYPES.contains(&oid.as_str()) {
        return Err(format!("its algorithm {oid} is not a known key type"));
    }
    if oid == ca_oid {
        return Err(format!(
            "it has the CA's own key algorithm {oid}, so it cannot be told apart from the CA's key"
        ));
    }
    Ok(oid)
}
