//! The cloud-credential fakes behind [`crate::model_server::FakeModelServer`] (design/08 §7.3):
//! AWS `SigV4` signing and checking, a fake STS `AssumeRole`, and a fake Google token endpoint for
//! the service-account `jwt-bearer` grant. Nothing here is feature-gated: `fort-testkit` is only
//! ever a dev-dependency (ARC-017).

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;

/// AWS credentials. `Debug` never shows the secret or the session token.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// `AKIA…` (base) or `ASIA…` (minted).
    pub access_key: String,
    /// The secret access key.
    pub secret: String,
    /// The session token of temporary credentials.
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

/// AWS Signature Version 4 (header form).
pub mod sigv4 {
    use std::fmt::Write as _;

    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    use super::Credentials;

    type HmacSha256 = Hmac<Sha256>;

    /// What a signature covers.
    #[derive(Clone, Debug)]
    pub struct SigningInput<'a> {
        /// `GET`, `POST`, …
        pub method: &'a str,
        /// The request path as sent.
        pub path: &'a str,
        /// The raw query string, without `?`.
        pub query: &'a str,
        /// The signed headers, names in any case.
        pub headers: &'a [(String, String)],
        /// The body.
        pub body: &'a [u8],
        /// `x-amz-date`, e.g. `20150830T123600Z`.
        pub amz_date: &'a str,
        /// The region, e.g. `us-east-1`.
        pub region: &'a str,
        /// The signing name, e.g. `bedrock` or `sts`.
        pub service: &'a str,
    }

    /// Why a request's signature was refused.
    #[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
    pub enum SigV4Error {
        /// No `AWS4-HMAC-SHA256` authorization, or it is malformed.
        #[error("malformed SigV4 authorization")]
        Malformed,
        /// The access key is not known.
        #[error("unknown access key")]
        UnknownKey,
        /// The signature does not match.
        #[error("signature mismatch")]
        Mismatch,
    }

    /// Lower-case hex.
    pub fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    fn unhex(s: &str) -> Option<Vec<u8>> {
        s.len()
            .is_multiple_of(2)
            .then(|| {
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
                    .collect()
            })
            .flatten()
    }

    /// HMAC accepts keys of any length; an error would give an empty MAC that never matches.
    fn hmac(key: &[u8], data: &str) -> Vec<u8> {
        <HmacSha256 as KeyInit>::new_from_slice(key).map_or_else(
            |_| Vec::new(),
            |mut m| {
                m.update(data.as_bytes());
                m.finalize().into_bytes().to_vec()
            },
        )
    }

    /// RFC 3986 encoding of one path segment, as `SigV4` canonicalises it (`%` included).
    fn encode(s: &str) -> String {
        s.bytes().fold(String::new(), |mut out, b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
    }

    fn scope(i: &SigningInput<'_>) -> String {
        let date = i.amz_date.get(..8).unwrap_or_default();
        format!("{date}/{}/{}/aws4_request", i.region, i.service)
    }

    fn signed_names(i: &SigningInput<'_>) -> Vec<String> {
        let mut names: Vec<String> = i.headers.iter().map(|(k, _)| k.to_lowercase()).collect();
        names.sort();
        names.dedup();
        names
    }

    fn string_to_sign(i: &SigningInput<'_>) -> String {
        let path: Vec<String> = i.path.split('/').map(encode).collect();
        let mut query: Vec<&str> = i.query.split('&').filter(|q| !q.is_empty()).collect();
        query.sort_unstable();
        let names = signed_names(i);
        let headers = names.iter().fold(String::new(), |mut out, n| {
            let vals: Vec<String> = i
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect();
            let _ = writeln!(out, "{n}:{}", vals.join(","));
            out
        });
        let canonical = format!(
            "{}\n{}\n{}\n{headers}\n{}\n{}",
            i.method,
            path.join("/"),
            query.join("&"),
            names.join(";"),
            hex(&Sha256::digest(i.body)),
        );
        let digest = hex(&Sha256::digest(canonical.as_bytes()));
        format!("AWS4-HMAC-SHA256\n{}\n{}\n{digest}", i.amz_date, scope(i))
    }

    fn signing_key(secret: &str, i: &SigningInput<'_>) -> Vec<u8> {
        let date = i.amz_date.get(..8).unwrap_or_default();
        let k = hmac(format!("AWS4{secret}").as_bytes(), date);
        let k = hmac(&k, i.region);
        let k = hmac(&k, i.service);
        hmac(&k, "aws4_request")
    }

    /// The `Authorization` header value for `i` signed with `c`.
    pub fn sign(i: &SigningInput<'_>, c: &Credentials) -> String {
        let sig = hex(&hmac(&signing_key(&c.secret, i), &string_to_sign(i)));
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={sig}",
            c.access_key,
            scope(i),
            signed_names(i).join(";")
        )
    }

    /// A parsed `Authorization: AWS4-HMAC-SHA256 …` value.
    #[derive(Debug)]
    pub struct Authorization {
        /// The access key.
        pub access_key: String,
        /// `<date>/<region>/<service>/aws4_request`.
        pub scope: Vec<String>,
        /// Lower-case signed header names.
        pub signed_headers: Vec<String>,
        signature: Vec<u8>,
    }

    /// Parses an `Authorization` value.
    pub fn parse(v: &str) -> Result<Authorization, SigV4Error> {
        let rest = v
            .strip_prefix("AWS4-HMAC-SHA256 ")
            .ok_or(SigV4Error::Malformed)?;
        let parts: Vec<(&str, &str)> = rest
            .split(',')
            .map(|p| p.trim().split_once('=').ok_or(SigV4Error::Malformed))
            .collect::<Result<_, _>>()?;
        let get = |k: &str| parts.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
        let cred = get("Credential").ok_or(SigV4Error::Malformed)?;
        let (access_key, scope) = cred.split_once('/').ok_or(SigV4Error::Malformed)?;
        let scope: Vec<String> = scope.split('/').map(str::to_owned).collect();
        let signed = get("SignedHeaders").ok_or(SigV4Error::Malformed)?;
        let signature = get("Signature")
            .and_then(unhex)
            .ok_or(SigV4Error::Malformed)?;
        if scope.len() != 4 || scope.last().map(String::as_str) != Some("aws4_request") {
            return Err(SigV4Error::Malformed);
        }
        Ok(Authorization {
            access_key: access_key.to_owned(),
            scope,
            signed_headers: signed.split(';').map(str::to_owned).collect(),
            signature,
        })
    }

    /// Checks `a`'s signature over `i` with `c`, in constant time.
    pub fn verify(
        a: &Authorization,
        i: &SigningInput<'_>,
        c: &Credentials,
    ) -> Result<(), SigV4Error> {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&signing_key(&c.secret, i))
            .map_err(|_| SigV4Error::Mismatch)?;
        m.update(string_to_sign(i).as_bytes());
        m.verify_slice(&a.signature)
            .map_err(|_| SigV4Error::Mismatch)
    }
}

/// Seconds since the epoch as `YYYYMMDDTHHMMSSZ` (`compact`) or `YYYY-MM-DDTHH:MM:SSZ`.
#[allow(
    clippy::many_single_char_names,
    reason = "the published algorithm's names"
)]
pub fn amz_date(t: SystemTime, compact: bool) -> String {
    let s = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (s / 86_400, s % 86_400);
    // Howard Hinnant's civil-from-days, for days since 1970-01-01.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let (hh, mm, ss) = (rem / 3600, rem % 3600 / 60, rem % 60);
    if compact {
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }
}

/// Checks a `SigV4`-signed request for `service`: `x-amz-date` within 15 min of now, any
/// `x-amz-content-sha256` equal to the body's hash, and a valid signature by credentials that
/// `lookup` knows. Returns those credentials.
pub(crate) fn check_request(
    parts: &axum::http::request::Parts,
    body: &[u8],
    service: &str,
    lookup: impl Fn(&str) -> Option<Credentials>,
) -> Result<Credentials, sigv4::SigV4Error> {
    use sha2::{Digest, Sha256};
    use sigv4::SigV4Error as E;
    let header = |n: &str| parts.headers.get(n).and_then(|v| v.to_str().ok());
    let auth = sigv4::parse(header("authorization").ok_or(E::Malformed)?)?;
    let date = header("x-amz-date").ok_or(E::Malformed)?;
    let skew = Duration::from_mins(15);
    let now = SystemTime::now();
    // The compact form sorts as text, so the window check is a string comparison.
    let fresh =
        amz_date(now - skew, true).as_str() <= date && date <= amz_date(now + skew, true).as_str();
    let body_hash = sigv4::hex(&Sha256::digest(body));
    let covers = |n: &str| auth.signed_headers.iter().any(|h| h == n);
    if !fresh
        || !covers("host")
        || !covers("x-amz-date")
        || header("x-amz-content-sha256").is_some_and(|h| h != body_hash)
        || auth.scope.first().map(String::as_str) != date.get(..8)
        || auth.scope.get(2).map(String::as_str) != Some(service)
    {
        return Err(E::Mismatch);
    }
    let creds = lookup(&auth.access_key).ok_or(E::UnknownKey)?;
    let headers: Vec<(String, String)> = auth
        .signed_headers
        .iter()
        .map(|n| Ok((n.clone(), header(n).ok_or(E::Malformed)?.to_owned())))
        .collect::<Result<_, E>>()?;
    let input = sigv4::SigningInput {
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or_default(),
        headers: &headers,
        body,
        amz_date: date,
        region: auth.scope.get(1).map_or("", String::as_str),
        service,
    };
    sigv4::verify(&auth, &input, &creds)?;
    Ok(creds)
}

/// Credentials and tokens the fakes minted, so the model routes can check them.
#[derive(Debug, Default)]
pub(crate) struct Minted {
    pub(crate) aws: HashMap<String, Credentials>,
    pub(crate) google: Vec<String>,
}

/// A fake Google service account: its email and the key JSON a Vertex client loads.
#[derive(Clone)]
pub struct ServiceAccountKey {
    /// `client_email`.
    pub email: String,
    /// The service-account key file, as JSON.
    pub key_json: String,
    pub(crate) public: DecodingKey,
}

impl std::fmt::Debug for ServiceAccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountKey")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

/// The token URL Vertex clients post their assertion to.
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

impl ServiceAccountKey {
    /// A new RSA service-account key for `email`.
    pub fn generate(email: &str) -> Result<Self, String> {
        let pair =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .map_err(|e| e.to_string())?;
        let public = DecodingKey::from_rsa_pem(pair.public_key_pem().as_bytes())
            .map_err(|e| e.to_string())?;
        let key_json = serde_json::json!({
            "type": "service_account", "client_email": email, "private_key_id": "fake",
            "private_key": pair.serialize_pem(), "token_uri": GOOGLE_TOKEN_URL,
        })
        .to_string();
        Ok(Self {
            email: email.to_owned(),
            key_json,
            public,
        })
    }
}

/// Checks a `jwt-bearer` assertion: RS256 by a registered service account, `iss` = its email,
/// `aud` = the token URL, at most one hour of life. Returns the account's email.
pub(crate) fn check_assertion(assertion: &str, accounts: &[ServiceAccountKey]) -> Option<String> {
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(assertion).ok()?;
    let sa = accounts
        .iter()
        .find(|a| claims.get("iss").and_then(Value::as_str) == Some(a.email.as_str()))?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[GOOGLE_TOKEN_URL]);
    v.set_issuer(&[&sa.email]);
    // `set_audience` checks `aud` only when present; Google requires it.
    v.set_required_spec_claims(&["exp", "iat", "aud", "iss"]);
    let c: Value = jsonwebtoken::decode(assertion, &sa.public, &v).ok()?.claims;
    let at = |n: &str| c.get(n).and_then(Value::as_u64);
    let (iat, exp) = (at("iat")?, at("exp")?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    // Issued no later than a minute from now, and at most an hour of life (as Google checks).
    (iat <= now + 60 && exp.checked_sub(iat)? <= 3600).then(|| sa.email.clone())
}

/// AWS's `AssumeRoleResponse` for minted credentials expiring an hour from now.
pub(crate) fn assume_role_xml(c: &Credentials) -> String {
    let exp = amz_date(SystemTime::now() + Duration::from_hours(1), false);
    format!(
        "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult>\
         <Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey>\
         <SessionToken>{}</SessionToken><Expiration>{exp}</Expiration></Credentials>\
         <AssumedRoleUser><AssumedRoleId>AROAFAKE:fort</AssumedRoleId>\
         <Arn>arn:aws:sts::000000000000:assumed-role/fort/fort</Arn></AssumedRoleUser>\
         </AssumeRoleResult><ResponseMetadata><RequestId>fake</RequestId></ResponseMetadata>\
         </AssumeRoleResponse>",
        c.access_key,
        c.secret,
        c.session_token.as_deref().unwrap_or_default()
    )
}

#[cfg(test)]
#[path = "fake_sts_tests.rs"]
mod tests;
