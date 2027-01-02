//! Host-side request checks for the pinned Claude Code development witness.
//!
//! This does not authorize or perform network I/O. The invocation owner must
//! separately check the signed requirement, local grant, and one-request budget.

use serde::Deserialize;
use std::fmt;

pub mod upstream;

/// The only upstream operation for the first noninteractive witness.
pub const UPSTREAM: &str = "https://api.anthropic.com/v1/messages?beta=true";
const ROUTE: &str = "/v1/messages?beta=true";
/// Inert authentication-shaped value, never a gateway grant or usable key.
pub const PLACEHOLDER: &str = "tm-development-placeholder-not-a-credential";
/// API metadata from the pinned 2.1.358 development fixture.
pub const API_VERSION: &str = "2023-06-01";
/// Exact beta features observed for the pinned, tool-free fixture.
pub const API_BETA: &str = concat!(
    "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,",
    "thinking-token-count-2026-05-13,effort-2025-11-24",
);
const MODEL: &str = "claude-sonnet-4-6";
/// Longest submitted prompt, in bytes of UTF-8.
pub const MAX_PROMPT_BYTES: usize = 16 * 1024;
const MAX_TOKENS: u16 = 4096;
const MAX_REQUEST_BYTES: usize = 65_495;

/// Request refusal reported without guest content or header values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// This is not the supported Messages operation.
    Route,
    /// Credential-shaped or protocol metadata is missing, duplicated or unsupported.
    Headers,
    /// The input exceeded its bound or did not match the supported schema.
    Body,
    /// The shape is valid, but exceeds this one-turn witness's policy.
    Policy,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Route => "unsupported Claude Messages operation",
            Self::Headers => "invalid Claude Messages headers",
            Self::Body => "invalid or oversized Claude Messages body",
            Self::Policy => "Claude Messages request is outside the invocation limits",
        })
    }
}

impl std::error::Error for Refusal {}

/// Bounded controls accepted by the shape check, not authority to send a request.
#[derive(Debug)]
pub struct CheckedRequest {
    max_tokens: u16,
}

impl CheckedRequest {
    /// Check the exact request received from the guest against the submitted prompt.
    ///
    /// Header names are compared case-insensitively. Only fixed upstream
    /// constants may be used; never forward the guest's header list. This
    /// does not forward guest body bytes, system text, or identity metadata.
    ///
    /// # Errors
    /// Refuses unsupported route, authentication, body shape or requested effects.
    pub fn validate(
        method: &str,
        route: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        prompt: &str,
    ) -> Result<Self, Refusal> {
        if method != "POST" || route != ROUTE {
            return Err(Refusal::Route);
        }
        if headers.len() > 48
            || headers.iter().any(|(name, _)| {
                [
                    "authorization",
                    "anthropic-workspace-id",
                    "anthropic-user-profile-id",
                    "transfer-encoding",
                    "content-encoding",
                ]
                .iter()
                .any(|blocked| name.eq_ignore_ascii_case(blocked))
            })
        {
            return Err(Refusal::Headers);
        }
        for (header, expected) in [
            ("x-api-key", PLACEHOLDER),
            ("anthropic-version", API_VERSION),
            ("anthropic-beta", API_BETA),
            ("content-type", "application/json"),
        ] {
            let mut found = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(header));
            if found.next().map(|(_, value)| *value) != Some(expected) || found.next().is_some() {
                return Err(Refusal::Headers);
            }
        }
        if body.len() > MAX_REQUEST_BYTES {
            return Err(Refusal::Body);
        }
        // Derived named structs can decode positional sequences as well as maps.
        // Require JSON objects; run the typed decoder on the original bytes
        // so its duplicate-key checks aren't lost to Value's normalization.
        let shape: serde_json::Value = serde_json::from_slice(body).map_err(|_| Refusal::Body)?;
        check_objects(&shape)?;
        let request: Request = serde_json::from_slice(body).map_err(|_| Refusal::Body)?;
        // The pinned CLI trims the prompt it was given.
        let sent = prompt.trim_end_matches(|c: char| c.is_ascii_whitespace());
        let [message] = request.messages.as_slice() else {
            return Err(Refusal::Policy);
        };
        if request.model != MODEL
            || !request.stream
            || !(1..=MAX_TOKENS).contains(&request.max_tokens)
            || !request.tools.is_empty()
            || message.role != "user"
            || prompt.len() > MAX_PROMPT_BYTES
            || sent.is_empty()
            || !message.content.matches(sent)
            || request
                .thinking
                .is_some_and(|thinking| thinking.kind != "disabled")
            || request.system.len() > 4
            || request.system.iter().any(|block| !block.allowed())
            || request
                .metadata
                .is_some_and(|metadata| metadata.user_id.len() > 512)
            || request
                .output_config
                .is_some_and(|config| !matches!(config.effort.as_str(), "low" | "medium" | "high"))
            || request
                .temperature
                .is_some_and(|value| !(0.0..=1.0).contains(&value))
        {
            return Err(Refusal::Policy);
        }
        Ok(Self {
            max_tokens: request.max_tokens,
        })
    }

    /// Check the raw HTTP/1.1 request bytes the guest's loopback client sent.
    ///
    /// # Errors
    /// Refuses anything that is not one complete request with a matching
    /// `content-length`, then applies [`Self::validate`].
    pub fn from_http(request: &[u8], prompt: &str) -> Result<Self, Refusal> {
        let split = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or(Refusal::Body)?;
        let head = std::str::from_utf8(&request[..split]).map_err(|_| Refusal::Headers)?;
        let body = &request[split + 4..];
        let mut lines = head.split("\r\n");
        let mut start = lines.next().unwrap_or_default().split(' ');
        let (Some(method), Some(route), Some("HTTP/1.1"), None) =
            (start.next(), start.next(), start.next(), start.next())
        else {
            return Err(Refusal::Route);
        };
        let headers = lines
            .map(|line| {
                line.split_once(':')
                    .map(|(name, value)| (name, value.trim()))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Refusal::Headers)?;
        let mut lengths = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        match (lengths.next(), lengths.next()) {
            (Some((_, length)), None) if length.parse() == Ok(body.len()) => (),
            _ => return Err(Refusal::Body),
        }
        Self::validate(method, route, &headers, body, prompt)
    }

    /// Accepted output ceiling for the independently constructed host request.
    pub fn max_tokens(&self) -> u16 {
        self.max_tokens
    }
}

fn check_objects(shape: &serde_json::Value) -> Result<(), Refusal> {
    let request = shape.as_object().ok_or(Refusal::Body)?;
    fn object(value: &serde_json::Value) -> bool {
        value.is_object() || value.is_null()
    }
    fn blocks(value: &serde_json::Value) -> bool {
        value.as_array().is_some_and(|blocks| {
            blocks.iter().all(|block| {
                block
                    .as_object()
                    .is_some_and(|fields| fields.get("cache_control").is_none_or(object))
            })
        })
    }
    if ["thinking", "metadata", "output_config"]
        .into_iter()
        .any(|field| !request.get(field).is_none_or(object))
        || !request.get("system").is_none_or(blocks)
        || !request
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|messages| {
                messages.iter().all(|message| {
                    message.as_object().is_some_and(|fields| {
                        fields
                            .get("content")
                            .is_some_and(|content| content.is_string() || blocks(content))
                    })
                })
            })
    {
        return Err(Refusal::Body);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    model: String,
    stream: bool,
    max_tokens: u16,
    messages: Vec<Message>,
    #[serde(default)]
    system: Vec<TextBlock>,
    #[serde(default)]
    tools: Vec<serde::de::IgnoredAny>,
    thinking: Option<Thinking>,
    metadata: Option<Metadata>,
    output_config: Option<OutputConfig>,
    temperature: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: String,
    content: Content,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Blocks(Vec<TextBlock>),
}

impl Content {
    fn matches(&self, prompt: &str) -> bool {
        match self {
            Self::Text(text) => text == prompt,
            Self::Blocks(blocks) => matches!(
                blocks.as_slice(),
                [block] if block.allowed() && block.text == prompt
            ),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextBlock {
    #[serde(rename = "type")]
    kind: String,
    text: String,
    cache_control: Option<CacheControl>,
}

impl TextBlock {
    fn allowed(&self) -> bool {
        self.kind == "text"
            && self.cache_control.as_ref().is_none_or(|cache| {
                cache.kind == "ephemeral" && cache.ttl.as_deref().is_none_or(|ttl| ttl == "5m")
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheControl {
    #[serde(rename = "type")]
    kind: String,
    ttl: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Thinking {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    user_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputConfig {
    effort: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROMPT: &str = "Reply with OK.";
    const HEADERS: &[(&str, &str)] = &[
        ("X-Api-Key", PLACEHOLDER),
        ("anthropic-version", API_VERSION),
        ("anthropic-beta", API_BETA),
        ("Content-Type", "application/json"),
    ];
    // Shape observed from 2.1.358; system text and metadata are synthetic.
    const BODY: &str = r#"{
        "model": "claude-sonnet-4-6", "stream": true, "max_tokens": 256,
        "messages": [{"role":"user","content":[{"type":"text","text":"Reply with OK."}]}],
        "system": [{"type":"text","text":"fixture"}, {"type":"text","text":"fixture","cache_control":{"type":"ephemeral"}}],
        "tools": [], "thinking": {"type":"disabled"}, "metadata":{"user_id":"fixture"},
        "output_config":{"effort":"medium"}, "temperature":1
    }"#;

    fn http(extra: &str, body: &str) -> Vec<u8> {
        format!(
            "POST {ROUTE} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Api-Key: {PLACEHOLDER}\r\n\
             anthropic-version: {API_VERSION}\r\nanthropic-beta: {API_BETA}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn checks_the_raw_http_request_the_guest_sent() -> Result<(), Refusal> {
        assert_eq!(
            CheckedRequest::from_http(&http("", BODY), PROMPT)?.max_tokens(),
            256
        );
        let refused = |request: Vec<u8>| CheckedRequest::from_http(&request, PROMPT).err();
        assert_eq!(
            refused(http("Authorization: x\r\n", BODY)),
            Some(Refusal::Headers)
        );
        assert_eq!(
            refused(http("", &BODY.replace("256", "4097"))),
            Some(Refusal::Policy)
        );
        assert_eq!(
            refused(http("Content-Length: 3\r\n", BODY)),
            Some(Refusal::Body)
        );
        assert_eq!(refused(b"POST /".to_vec()), Some(Refusal::Body));
        let mut short = http("", BODY);
        short.pop();
        assert_eq!(refused(short), Some(Refusal::Body));
        for head in ["POST /v1/messages?beta=true HTTP/1.0", "POST x"] {
            assert_eq!(
                refused(format!("{head}\r\n\r\n").into_bytes()),
                Some(Refusal::Route)
            );
        }
        let get = String::from_utf8(http("", BODY)).map(|text| text.replacen("POST", "GET", 1));
        assert_eq!(
            refused(get.expect("utf8").into_bytes()),
            Some(Refusal::Route)
        );
        assert_eq!(
            refused(b"POST /v1/messages?beta=true HTTP/1.1\r\nnocolon\r\n\r\n".to_vec()),
            Some(Refusal::Headers)
        );
        assert_eq!(
            refused(b"POST /v1/messages?beta=true HTTP/1.1\r\n\xff: x\r\n\r\n".to_vec()),
            Some(Refusal::Headers)
        );
        Ok(())
    }

    #[test]
    fn returns_only_bounded_controls_without_retaining_guest_text() -> Result<(), Refusal> {
        let checked = CheckedRequest::validate("POST", ROUTE, HEADERS, BODY.as_bytes(), PROMPT)?;
        assert_eq!(checked.max_tokens(), 256);
        assert!(!format!("{checked:?}").contains(PROMPT));
        assert_eq!(UPSTREAM, "https://api.anthropic.com/v1/messages?beta=true");
        assert!(Content::Text(PROMPT.into()).matches(PROMPT));
        Ok(())
    }

    #[test]
    fn accepts_sanitized_shape_from_the_real_cli_when_provisioned()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(path) = std::env::var_os("TM_CLAUDE_MESSAGES_SHAPE_FIXTURE") else {
            // Needs a live capture, so it is never required. Not `eprintln!`, which is captured.
            std::io::Write::write_all(
                &mut std::io::stderr(),
                b"NOT RUN accepts_sanitized_shape: TM_CLAUDE_MESSAGES_SHAPE_FIXTURE is unset\n",
            )?;
            return Ok(());
        };
        check_capture(std::path::Path::new(&path))
    }

    /// The same check on a capture written here, so it runs without a live one.
    #[test]
    fn a_capture_of_the_expected_shape_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("tm-capture-{}", std::process::id()));
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "method": "POST",
                "route": ROUTE,
                "headers": HEADERS,
                "body": serde_json::from_str::<serde_json::Value>(BODY)?,
            }))?,
        )?;
        let checked = check_capture(&path);
        std::fs::remove_file(&path)?;
        checked
    }

    fn check_capture(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Deserialize)]
        struct Captured {
            method: String,
            route: String,
            headers: Vec<(String, String)>,
            body: serde_json::Value,
        }
        let request: Captured =
            serde_json::from_slice(&crate::input::read_bounded(path, MAX_REQUEST_BYTES)?)?;
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let body = serde_json::to_vec(&request.body)?;
        assert_eq!(
            CheckedRequest::validate(&request.method, &request.route, &headers, &body, PROMPT)?
                .max_tokens(),
            256
        );
        Ok(())
    }

    #[test]
    fn refuses_route_credential_and_header_overrides() {
        for (method, route) in [
            ("GET", ROUTE),
            ("POST", "/v1/messages"),
            ("POST", "/v1/messages?beta=true&x=1"),
            ("POST", "https://other.example/v1/messages?beta=true"),
        ] {
            assert_eq!(
                CheckedRequest::validate(method, route, HEADERS, BODY.as_bytes(), PROMPT)
                    .unwrap_err(),
                Refusal::Route
            );
        }
        for bad in [
            vec![],
            vec![("content-type", "application/json"); 49],
            [HEADERS, &[("x-api-key", PLACEHOLDER)]].concat(),
            [HEADERS, &[("Authorization", "Bearer fixture")]].concat(),
            [HEADERS, &[("anthropic-workspace-id", "fixture")]].concat(),
            [HEADERS, &[("anthropic-user-profile-id", "fixture")]].concat(),
            [HEADERS, &[("Transfer-Encoding", "chunked")]].concat(),
            [HEADERS, &[("anthropic-beta", "fixture")]].concat(),
        ] {
            assert_eq!(
                CheckedRequest::validate("POST", ROUTE, &bad, BODY.as_bytes(), PROMPT).unwrap_err(),
                Refusal::Headers
            );
        }
    }

    #[test]
    fn refuses_extra_work_and_ambiguous_json() {
        for (old, new, reason) in [
            ("claude-sonnet-4-6", "other-model", Refusal::Policy),
            ("\"stream\": true", "\"stream\": false", Refusal::Policy),
            ("256", "4097", Refusal::Policy),
            ("256", "0", Refusal::Policy),
            ("256", "256, \"max_tokens\": 1", Refusal::Body),
            ("Reply with OK.", "Different prompt.", Refusal::Policy),
            (
                "\"role\":\"user\"",
                "\"role\":\"assistant\"",
                Refusal::Policy,
            ),
            (
                "\"tools\": []",
                "\"tools\": [{\"type\":\"web_search\"}]",
                Refusal::Policy,
            ),
            (
                "\"tools\": []",
                "\"tools\": [], \"mcp_servers\": []",
                Refusal::Body,
            ),
            (
                "\"type\":\"disabled\"",
                "\"type\":\"adaptive\"",
                Refusal::Policy,
            ),
            (
                "\"type\":\"ephemeral\"",
                "\"type\":\"ephemeral\", \"ttl\":\"1h\"",
                Refusal::Policy,
            ),
            (
                "\"effort\":\"medium\"",
                "\"effort\":\"unsupported\"",
                Refusal::Policy,
            ),
            ("\"temperature\":1", "\"temperature\":2", Refusal::Policy),
            ("{\"type\":\"disabled\"}", "[\"disabled\"]", Refusal::Body),
            ("{\"user_id\":\"fixture\"}", "[\"fixture\"]", Refusal::Body),
        ] {
            let body = BODY.replace(old, new);
            assert_eq!(
                CheckedRequest::validate("POST", ROUTE, HEADERS, body.as_bytes(), PROMPT)
                    .unwrap_err(),
                reason,
                "{old} -> {new}",
            );
        }
        let large = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert_eq!(
            CheckedRequest::validate("POST", ROUTE, HEADERS, &large, PROMPT).unwrap_err(),
            Refusal::Body,
        );
    }

    #[test]
    fn trailing_whitespace_in_the_prompt_is_ignored() -> Result<(), Refusal> {
        let prompt = format!("{PROMPT}\n");
        CheckedRequest::validate("POST", ROUTE, HEADERS, BODY.as_bytes(), &prompt)?;
        Ok(())
    }

    #[test]
    fn bounds_the_prompt_and_output() {
        let check = |body: &str, prompt: &str| {
            CheckedRequest::validate("POST", ROUTE, HEADERS, body.as_bytes(), prompt)
                .map(|checked| checked.max_tokens())
        };
        assert_eq!(check(&BODY.replace("256", "4096"), PROMPT), Ok(4096));
        assert_eq!(
            check(&BODY.replace("256", "4097"), PROMPT),
            Err(Refusal::Policy)
        );
        let long = "x".repeat(16384);
        assert_eq!(check(&BODY.replace(PROMPT, &long), &long), Ok(256));
        let longer = "x".repeat(16385);
        assert_eq!(
            check(&BODY.replace(PROMPT, &longer), &longer),
            Err(Refusal::Policy)
        );
        // The text a blank prompt trims to must not match either.
        assert_eq!(
            check(&BODY.replace(PROMPT, ""), " \t\r\n"),
            Err(Refusal::Policy)
        );
    }

    #[test]
    fn refuses_unpermitted_system_blocks_and_additional_turns() {
        for change in [
            serde_json::json!({"system": [{"type": "image", "text": "fixture"}]}),
            serde_json::json!({"system": vec![serde_json::json!({"type": "text", "text": "fixture"}); 5]}),
            serde_json::json!({"metadata": {"user_id": "x".repeat(513)}}),
            serde_json::json!({"messages": []}),
            serde_json::json!({"messages": [
                {"role": "user", "content": PROMPT},
                {"role": "user", "content": PROMPT}
            ]}),
            serde_json::json!({"messages": [{"role": "user", "content": []}]}),
        ] {
            let mut body: serde_json::Value =
                serde_json::from_str(BODY).expect("valid fixture JSON");
            for (key, value) in change.as_object().expect("object patch") {
                body[key] = value.clone();
            }
            assert_eq!(
                CheckedRequest::validate(
                    "POST",
                    ROUTE,
                    HEADERS,
                    &body.to_string().into_bytes(),
                    PROMPT
                )
                .unwrap_err(),
                Refusal::Policy
            );
        }
    }
}
