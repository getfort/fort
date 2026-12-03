use super::sigv4::{SigningInput, sign};
use super::*;

#[test]
fn model_server_sigv4_known_answer() {
    // contract: PRV-002 (AWS SigV4 test suite `get-vanilla`: the fake agrees with real SDKs)
    let headers = [
        ("Host".to_owned(), "example.amazonaws.com".to_owned()),
        ("X-Amz-Date".to_owned(), "20150830T123600Z".to_owned()),
    ];
    let input = SigningInput {
        method: "GET",
        path: "/",
        query: "",
        headers: &headers,
        body: b"",
        amz_date: "20150830T123600Z",
        region: "us-east-1",
        service: "service",
    };
    let creds = Credentials {
        access_key: "AKIDEXAMPLE".into(),
        secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    assert_eq!(
        sign(&input, &creds),
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert!(!format!("{creds:?}").contains("wJalr"));
}

#[test]
fn model_server_amz_dates() {
    // contract: PRV-002
    let t = UNIX_EPOCH + Duration::from_mins(24_015_636);
    assert_eq!(amz_date(t, true), "20150830T123600Z");
    assert_eq!(amz_date(t, false), "2015-08-30T12:36:00Z");
    assert_eq!(
        amz_date(UNIX_EPOCH + Duration::from_hours(264_384), true),
        "20000229T000000Z"
    );
}
