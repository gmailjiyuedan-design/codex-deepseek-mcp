"""A separate test-only server, with no API keys, sockets or configurable endpoint."""

import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent import URL, Worker
from server import build


def reply(request):
    assert str(request.url) == URL and request.headers["Authorization"] == "Bearer dummy-test"
    payload = json.loads(request.content)
    messages = payload["messages"]
    assert "blocked-data" not in request.content.decode()
    answer = {"role": "assistant", "content": "已检查 src/main.py:1。"}
    reason = "stop"
    if payload["model"] == "deepseek-v4-pro" and len(messages) == 2:
        answer = {
            "role": "assistant",
            "content": None,
            "reasoning_content": "test-private-note",
            "tool_calls": [
                {
                    "id": "test-1",
                    "type": "function",
                    "function": {
                        "name": "stage_edit",
                        "arguments": json.dumps(
                            {"path": "src/main.py", "before": "value = 1", "after": "value = 2"}
                        ),
                    },
                }
            ],
        }
        reason = "tool_calls"
    return httpx.Response(
        200,
        json={
            "choices": [{"message": answer, "finish_reason": reason}],
            "usage": {
                "prompt_tokens": 320,
                "completion_tokens": 50,
                "prompt_cache_hit_tokens": 100,
            },
        },
    )


if __name__ == "__main__":
    build(Worker(Path(sys.argv[1]), lambda: "dummy-test", httpx.MockTransport(reply))).run(
        transport="stdio"
    )
