//! GitHub over HTTPS (SPEC §16): GraphQL and a few REST reads, nothing else.
//!
//! The token comes from `GH_TOKEN`, else `GITHUB_TOKEN`. It is held here and
//! never formatted into an error, a report or the journal.

use std::time::Duration;

use def0_core::{ErrorKind, ScanError};
use serde_json::Value;

/// Largest response body def0 reads.
pub const MAX_BODY: u64 = 16 * 1024 * 1024;
/// Time limit of one request, body included.
pub const TIMEOUT: Duration = Duration::from_secs(30);

const API: &str = "https://api.github.com";

fn net_err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Network, detail)
}

/// A secret that prints as `<redacted>`.
#[derive(Clone)]
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Token {
    /// `GH_TOKEN`, else `GITHUB_TOKEN`: printable ASCII, 1 to 1024 bytes.
    ///
    /// # Errors
    /// ERROR when neither is set or the value is not a plausible token.
    pub fn from_env() -> Result<Self, ScanError> {
        let raw = ["GH_TOKEN", "GITHUB_TOKEN"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .ok_or_else(|| net_err("no GitHub token: set GH_TOKEN or GITHUB_TOKEN"))?;
        Self::new(raw)
    }

    /// # Errors
    /// ERROR when the value is not printable ASCII of 1 to 1024 bytes.
    pub fn new(raw: String) -> Result<Self, ScanError> {
        let ok = (1..=1024).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic());
        if ok {
            Ok(Self(raw))
        } else {
            Err(net_err("the GitHub token is not a plausible token"))
        }
    }

    /// The `Authorization` value git sends for HTTPS (basic, as GitHub
    /// documents for tokens).
    #[must_use]
    pub fn basic_header(&self) -> String {
        format!(
            "Authorization: basic {}",
            base64(format!("x-access-token:{}", self.0).as_bytes())
        )
    }
}

/// Standard base64 with padding (for the git header only).
fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let idx = |shift: u32| char::from(T[((n >> shift) & 63) as usize]);
        out.push(idx(18));
        out.push(idx(12));
        out.push(if chunk.len() > 1 { idx(6) } else { '=' });
        out.push(if chunk.len() > 2 { idx(0) } else { '=' });
    }
    out
}

/// What a REST read found.
pub enum Rest {
    Found(Value),
    NotFound,
}

/// An HTTPS client for `api.github.com`.
pub struct Client {
    agent: ureq::Agent,
    token: Token,
}

impl Client {
    #[must_use]
    pub fn new(token: Token) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .https_only(true)
            .max_redirects(0)
            .proxy(None)
            .user_agent("def0")
            .build()
            .into();
        Self { agent, token }
    }

    #[must_use]
    pub fn token(&self) -> &Token {
        &self.token
    }

    fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Value), ScanError> {
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => ScanError::new(
                    ErrorKind::LimitExceeded,
                    "a GitHub answer is larger than def0 reads",
                ),
                _ => net_err("cannot read the GitHub answer"),
            })?;
        let v = serde_json::from_str(&text)
            .map_err(|_| net_err("GitHub answered with something that is not JSON"))?;
        Ok((status, v))
    }

    /// A GraphQL query; any `errors` in the answer is ERROR.
    ///
    /// # Errors
    /// ERROR when the request fails, is refused, or the answer has errors.
    pub fn graphql(&self, query: &str, variables: &Value) -> Result<Value, ScanError> {
        let body = serde_json::json!({ "query": query, "variables": variables }).to_string();
        let resp = self
            .agent
            .post(format!("{API}/graphql"))
            .header("Authorization", format!("bearer {}", self.token.0))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|_| net_err("the GitHub request failed"))?;
        let (status, v) = Self::read(resp)?;
        graphql_data(status, v)
    }

    /// A REST GET under `https://api.github.com/` (`path` without the slash).
    ///
    /// # Errors
    /// ERROR on any status but 200 and 404.
    pub fn get(&self, path: &str) -> Result<Rest, ScanError> {
        let resp = self
            .agent
            .get(format!("{API}/{path}"))
            .header("Authorization", format!("bearer {}", self.token.0))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .call()
            .map_err(|_| net_err("the GitHub request failed"))?;
        let (status, v) = Self::read(resp)?;
        rest_result(status, v)
    }
}

/// The `data` of a GraphQL answer: only a 200 without `errors` has one.
fn graphql_data(status: u16, mut v: Value) -> Result<Value, ScanError> {
    if status != 200 {
        return Err(net_err("GitHub refused the GraphQL request"));
    }
    if v.get("errors").is_some_and(|e| !e.is_null()) {
        return Err(net_err("GitHub answered the GraphQL request with errors"));
    }
    v.get_mut("data")
        .filter(|d| d.is_object())
        .map(Value::take)
        .ok_or_else(|| net_err("the GitHub answer has no data"))
}

/// A REST answer: 200 is found, 404 is not found, anything else is ERROR.
fn rest_result(status: u16, v: Value) -> Result<Rest, ScanError> {
    match status {
        200 => Ok(Rest::Found(v)),
        404 => Ok(Rest::NotFound),
        _ => Err(net_err("GitHub refused the request")),
    }
}

/// `owner/repo` as GitHub allows the names: owner 1 to 39 of `[A-Za-z0-9-]`,
/// repository 1 to 100 of `[A-Za-z0-9._-]`, not `.` or `..`.
#[must_use]
pub fn split_repo(s: &str) -> Option<(&str, &str)> {
    let (o, r) = s.split_once('/')?;
    valid_owner(o).then_some(())?;
    let ok = (1..=100).contains(&r.len())
        && r != "."
        && r != ".."
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then_some((o, r))
}

#[must_use]
pub fn valid_owner(o: &str) -> bool {
    (1..=39).contains(&o.len()) && o.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_clean_answer_is_data() {
        let ok = json!({"data": {"x": 1}});
        assert_eq!(graphql_data(200, ok.clone()).unwrap(), json!({"x": 1}));
        for (st, v) in [
            (401, ok.clone()),
            (502, ok.clone()),
            (200, json!({"data": {"x": 1}, "errors": [{"message": "m"}]})),
            (200, json!({"data": null})),
            (200, json!({})),
        ] {
            assert!(graphql_data(st, v.clone()).is_err(), "{st} {v}");
        }
        assert!(matches!(rest_result(200, json!({})), Ok(Rest::Found(_))));
        assert!(matches!(rest_result(404, json!({})), Ok(Rest::NotFound)));
        for st in [301, 403, 410, 500] {
            assert!(rest_result(st, json!({})).is_err(), "{st}");
        }
    }

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn token_never_prints_and_rejects_junk() {
        let t = Token::new("ghp_abc".into()).unwrap();
        assert_eq!(format!("{t:?}"), "<redacted>");
        for bad in ["", "a b", "a\nb", &"x".repeat(1025)] {
            assert!(Token::new(bad.to_owned()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn repo_names_are_checked() {
        assert_eq!(
            split_repo("fabriziosalmi/def0"),
            Some(("fabriziosalmi", "def0"))
        );
        assert_eq!(split_repo("a-b/c.d_e"), Some(("a-b", "c.d_e")));
        for bad in [
            "def0",
            "/x",
            "a/",
            "a/..",
            "a/.",
            "a/b/c",
            "a b/c",
            "a/b?x",
            &format!("{}/x", "a".repeat(40)),
        ] {
            assert!(split_repo(bad).is_none(), "{bad}");
        }
    }
}
