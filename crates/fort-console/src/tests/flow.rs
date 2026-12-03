//! Sign-in and API calls as a browser makes them.

use openidconnect::reqwest;
use tonic::codegen::http::{Method, StatusCode, header};

use super::harness::World;
use super::web::{Answer, frame, request, send};
use crate::auth_routes::{LOGIN_COOKIE, SESSION_COOKIE};

/// The console's origin in every world (`console.public_url`'s default).
pub(crate) const ORIGIN: &str = "http://127.0.0.1:7451";
/// A desktop Chrome user agent.
pub(crate) const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

/// A signed-in browser.
#[derive(Clone)]
pub(crate) struct Signed {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

/// The first answer of a sign-in, and what the browser keeps from it.
pub(crate) struct Started {
    pub(crate) answer: Answer,
    pub(crate) state_cookie: String,
}

impl World {
    /// `GET /auth/login?method=oidc&return=/approvals` with `ua`.
    pub(crate) async fn login_page(&self, ua: &str) -> Answer {
        let req = request(
            Method::GET,
            "/auth/login?method=oidc&return=/approvals",
            &[("user-agent", ua)],
            vec![],
        );
        send(&self.console, req).await
    }

    /// Starts a sign-in; the answer must be the redirect to the IdP.
    pub(crate) async fn start(&self) -> Started {
        let answer = self.login_page(CHROME).await;
        assert_eq!(answer.status, StatusCode::FOUND, "{}", answer.text());
        let state_cookie = answer.cookie(LOGIN_COOKIE).unwrap();
        Started {
            answer,
            state_cookie,
        }
    }

    /// The browser at the IdP: returns the callback's path and query the IdP redirects to.
    pub(crate) async fn at_idp(&self, authorize: &str) -> String {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = http.get(authorize).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        let to = resp.headers()[header::LOCATION.as_str()]
            .to_str()
            .unwrap()
            .to_owned();
        let u = reqwest::Url::parse(&to).unwrap();
        assert_eq!(u.origin().ascii_serialization(), ORIGIN);
        format!("{}?{}", u.path(), u.query().unwrap_or_default())
    }

    /// `GET <callback>` with the login cookie `state` (if any).
    pub(crate) async fn callback(&self, path_query: &str, state: Option<&str>) -> Answer {
        let cookie = state.map(|s| format!("{LOGIN_COOKIE}={s}"));
        let headers: Vec<(&str, &str)> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
        send(
            &self.console,
            request(Method::GET, path_query, &headers, vec![]),
        )
        .await
    }

    /// The whole sign-in; panics unless it succeeds.
    pub(crate) async fn sign_in(&self) -> Signed {
        let s = self.start().await;
        let cb = self.at_idp(&s.answer.location()).await;
        let done = self.callback(&cb, Some(&s.state_cookie)).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
        assert_eq!(done.location(), "/approvals");
        let cookie = done.cookie(SESSION_COOKIE).unwrap();
        let info = self.session_info(&cookie).await;
        assert_eq!(info.status, StatusCode::OK, "{}", info.text());
        let v: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
        Signed {
            cookie,
            csrf: v["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    /// `GET /auth/session`.
    pub(crate) async fn session_info(&self, cookie: &str) -> Answer {
        let c = format!("{SESSION_COOKIE}={cookie}");
        send(
            &self.console,
            request(Method::GET, "/auth/session", &[("cookie", &c)], vec![]),
        )
        .await
    }

    /// A gRPC-web call with these exact extra headers.
    pub(crate) async fn raw_call(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        msg: &impl prost::Message,
    ) -> Answer {
        let req = request(Method::POST, path, headers, frame(msg));
        send(&self.console, req).await
    }

    /// A well-formed gRPC-web call on `s`.
    pub(crate) async fn call(&self, s: &Signed, path: &str, msg: &impl prost::Message) -> Answer {
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let headers = [
            ("content-type", "application/grpc-web+proto"),
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ];
        self.raw_call(path, &headers, msg).await
    }

    /// `POST /auth/logout` on `s`.
    pub(crate) async fn logout(&self, s: &Signed) -> Answer {
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ];
        send(
            &self.console,
            request(Method::POST, "/auth/logout", &headers, vec![]),
        )
        .await
    }
}

/// `WhoAmI`, which any signed-in principal may call.
pub(crate) const WHOAMI: &str = "/fort.v1.IdentityService/WhoAmI";

/// An empty `WhoAmI` request.
pub(crate) fn whoami() -> fort_proto::v1::WhoAmIRequest {
    fort_proto::v1::WhoAmIRequest::default()
}
