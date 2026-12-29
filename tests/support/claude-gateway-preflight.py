"""Observe the first real Claude Code request on isolated Linux loopback.

This probe does not provide inference, use a real credential, or contact an
upstream. Run it in a network-disabled arm64 Linux container with the
verified software fixture mounted at /software.
"""

import argparse
import http.server
import json
import subprocess
import threading


PLACEHOLDER = "tm-development-placeholder-not-a-credential"
PROMPT = "Reply with OK."
LIMIT = 16 * 1024
MAX_OUTPUT_TOKENS = 256
BETA = (
    "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,"
    "thinking-token-count-2026-05-13,effort-2025-11-24"
)
HEADERS = {
    "x-api-key": PLACEHOLDER,
    "content-type": "application/json",
    "anthropic-version": "2023-06-01",
    "anthropic-beta": BETA,
}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def sanitized_body(body):
    (message,) = body["messages"]
    (prompt_block,) = message["content"]
    assert set(message) == {"role", "content"} and message["role"] == "user"
    assert prompt_block["text"] == PROMPT
    assert body["model"] == "claude-sonnet-4-6"
    assert body["stream"] is True and body["max_tokens"] == MAX_OUTPUT_TOKENS
    assert body["tools"] == [] and body["thinking"] in (None, {"type": "disabled"})
    assert set(body["metadata"]) == {"user_id"}
    assert len(body["metadata"]["user_id"].encode()) <= 512
    assert set(body["output_config"]) == {"effort"}
    assert body["output_config"]["effort"] in ("low", "medium", "high")
    assert 0 <= body["temperature"] <= 1
    assert len(body["system"]) <= 4

    def text_block(block, text):
        assert block["type"] == "text" and isinstance(block["text"], str)
        checked = {"type": "text", "text": text}
        if "cache_control" in block:
            cache = block["cache_control"]
            assert cache in ({"type": "ephemeral"}, {"type": "ephemeral", "ttl": "5m"})
            checked["cache_control"] = cache
        assert set(block) == set(checked)
        return checked

    result = {
        key: body[key]
        for key in ("model", "stream", "max_tokens", "tools", "thinking", "output_config", "temperature")
    }
    result.update(
        messages=[{"role": "user", "content": [text_block(prompt_block, PROMPT)]}],
        system=[text_block(block, "fixture") for block in body["system"]],
        metadata={"user_id": "fixture"},
    )
    assert set(result) == set(body)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", action="store_true", help="emit sanitized JSON for the Rust test")
    args = parser.parse_args()
    observations = []
    fixtures = []
    request_seen = threading.Event()

    class Collector(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.connection.settimeout(3)
            try:
                (length,) = self.headers.get_all("content-length", [])
                size = int(length)
                assert 0 < size <= LIMIT and len(self.headers) <= 48
                for name, value in HEADERS.items():
                    assert self.headers.get_all(name) == [value]
                for name in ("authorization", "anthropic-workspace-id", "anthropic-user-profile-id",
                             "transfer-encoding", "content-encoding"):
                    assert name not in self.headers
                payload = self.rfile.read(size)
                assert len(payload) == size and self.path == "/v1/messages?beta=true"
                body = json.loads(payload, object_pairs_hook=unique_object)
                fixture = sanitized_body(body)
            except (ValueError, KeyError, TypeError, AttributeError, AssertionError, OSError):
                self.send_error(400)
                request_seen.set()
                return
            observations.append(
                {
                    "path": self.path,
                    "api_key_placeholder": self.headers.get("x-api-key") == PLACEHOLDER,
                    "authorization_header": "authorization" in self.headers,
                    "anthropic_version": self.headers.get("anthropic-version"),
                    "anthropic_beta": self.headers.get("anthropic-beta"),
                    "body_bytes": size,
                    "body_fields": sorted(body),
                    "message_content_types": [
                        [block["type"] for block in message["content"]]
                        if isinstance(message["content"], list)
                        else ["string"]
                        for message in body["messages"]
                    ],
                    "system_content_types": [
                        block["type"] for block in body["system"]
                    ],
                    "system_content_fields": [sorted(block) for block in body["system"]],
                    "metadata_fields": sorted(body.get("metadata", {})),
                    "output_config_fields": sorted(body.get("output_config", {})),
                    "model_matches_fixture": body.get("model") == "claude-sonnet-4-6",
                    "max_tokens": body.get("max_tokens"),
                    "thinking_disabled": body.get("thinking") in (None, {"type": "disabled"}),
                    "stream": body.get("stream") is True,
                    "tools": bool(body.get("tools")),
                }
            )
            if args.fixture:
                fixtures.append(
                    {
                        "method": self.command,
                        "route": self.path,
                        "headers": list(HEADERS.items()),
                        "body": fixture,
                    }
                )
            # Refuse the actual request. Do not synthesize Messages or SSE output.
            self.send_error(403)
            request_seen.set()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with subprocess.Popen(
                [
                    "/software/lib/ld-linux-aarch64.so.1",
                    "--library-path",
                    "/software/lib",
                    "/software/claude",
                    "--bare",
                    "--print",
                    "--verbose",
                    "--output-format",
                    "stream-json",
                    "--include-partial-messages",
                    "--tools",
                    "",
                    "--strict-mcp-config",
                    "--disable-slash-commands",
                    "--no-session-persistence",
                    "--model",
                    "claude-sonnet-4-6",
                    PROMPT,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd="/tmp",
                env={
                    "HOME": "/tmp",
                    "PATH": "/usr/bin:/bin",
                    "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                    "ANTHROPIC_API_KEY": PLACEHOLDER,
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                    "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(MAX_OUTPUT_TOKENS),
                    "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING": "1",
                    "MAX_THINKING_TOKENS": "0",
                },
            ) as child:
                if not request_seen.wait(timeout=10):
                    child.kill()
                    raise SystemExit("Claude Code made no observable gateway request")
                try:
                    status = child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise SystemExit("Claude Code did not exit after gateway refusal")
        finally:
            server.shutdown()
            thread.join()
    assert status != 0, "gateway refusal must not appear as inference success"
    assert len(observations) == 1, observations
    observed = observations[0]
    assert observed["path"] == "/v1/messages?beta=true", observed
    assert observed["api_key_placeholder"] and not observed["authorization_header"], observed
    assert observed["anthropic_version"] and observed["stream"] and not observed["tools"], observed
    assert observed["model_matches_fixture"], observed
    assert observed["max_tokens"] == MAX_OUTPUT_TOKENS and observed["thinking_disabled"], observed
    print(json.dumps(fixtures[0] if args.fixture else observed, sort_keys=True))


if __name__ == "__main__":
    main()
