"""
Mock LLM provider that mimics the OpenAI chat completions API.

Returns realistic-looking responses for testing the proxy pipeline
without burning real API credits.  Supports both streaming and
non-streaming modes.

Run standalone:  python -m mock_provider.server
"""

from __future__ import annotations

import json
import time
import uuid
import asyncio

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

app = FastAPI(title="Shadow-Work Mock LLM Provider", version="1.0.0")


# ──────────────────────────────────────────────
# Response templates
# ──────────────────────────────────────────────

_RESPONSES = {
    "hire": (
        "Based on the criteria provided, here is my evaluation:\n\n"
        "**Strengths:**\n"
        "- Strong technical background with 5+ years of experience\n"
        "- Excellent communication skills demonstrated in the interview\n"
        "- Relevant domain expertise in financial systems\n\n"
        "**Weaknesses:**\n"
        "- Limited experience with distributed systems\n"
        "- No prior management experience\n\n"
        "**Recommendation:** I would recommend proceeding to the next round. "
        "Risk Score: 0.35 (low risk)\n\n"
        "**Conclusion:** The candidate meets 4 out of 5 key criteria and "
        "shows strong potential for growth."
    ),
    "code": (
        "Here's a Python implementation for that:\n\n"
        "```python\n"
        "def process_data(records: list[dict]) -> dict:\n"
        "    \"\"\"Process and aggregate records.\"\"\"\n"
        "    result = {}\n"
        "    for record in records:\n"
        "        key = record.get('category', 'unknown')\n"
        "        result.setdefault(key, []).append(record)\n"
        "    return {\n"
        "        k: {'count': len(v), 'items': v}\n"
        "        for k, v in result.items()\n"
        "    }\n"
        "```\n\n"
        "This function groups records by category and returns counts with items."
    ),
    "analyze": (
        "Based on the data analysis:\n\n"
        "| Metric | Q1 | Q2 | Q3 | Q4 |\n"
        "|--------|-----|-----|-----|-----|\n"
        "| Revenue | $2.1M | $2.4M | $2.8M | $3.1M |\n"
        "| Growth | 12% | 14% | 17% | 11% |\n\n"
        "**Key Findings:**\n"
        "1. Revenue grew 47% year-over-year\n"
        "2. Q3 showed the strongest growth at 17%\n"
        "3. Customer acquisition cost decreased by 8%\n\n"
        "**Recommendation:** Focus marketing spend on the channels "
        "that drove Q3 performance."
    ),
    "default": (
        "I'd be happy to help with that. Here's my response:\n\n"
        "Based on the information provided, I can offer the following insights:\n\n"
        "1. The approach you've described is sound and follows industry best practices.\n"
        "2. Consider implementing error handling for edge cases.\n"
        "3. Documentation should be updated to reflect these changes.\n\n"
        "Let me know if you need me to elaborate on any of these points."
    ),
}


def _pick_response(messages: list[dict]) -> str:
    """Choose a response template based on the prompt content."""
    text = " ".join(m.get("content", "") for m in messages).lower()
    if any(kw in text for kw in ["hire", "candidate", "interview", "evaluate"]):
        return _RESPONSES["hire"]
    if any(kw in text for kw in ["code", "function", "implement", "debug", "script"]):
        return _RESPONSES["code"]
    if any(kw in text for kw in ["analyze", "data", "revenue", "trend", "forecast"]):
        return _RESPONSES["analyze"]
    return _RESPONSES["default"]


# ──────────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────────

@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    messages = body.get("messages", [])
    model = body.get("model", "mock-gpt-4")
    stream = body.get("stream", False)

    response_text = _pick_response(messages)
    completion_id = f"chatcmpl-mock-{uuid.uuid4().hex[:12]}"

    if stream:
        return StreamingResponse(
            _stream_response(completion_id, model, response_text),
            media_type="text/event-stream",
        )

    return JSONResponse(content={
        "id": completion_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": response_text},
            "finish_reason": "stop",
        }],
        "usage": {
            "prompt_tokens": sum(len(m.get("content", "").split()) for m in messages),
            "completion_tokens": len(response_text.split()),
            "total_tokens": 0,
        },
    })


async def _stream_response(completion_id: str, model: str, text: str):
    """Yield SSE chunks mimicking OpenAI streaming format."""
    words = text.split(" ")
    for i, word in enumerate(words):
        token = word + (" " if i < len(words) - 1 else "")
        chunk = {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {"content": token},
                "finish_reason": None,
            }],
        }
        yield f"data: {json.dumps(chunk)}\n\n"
        await asyncio.sleep(0.03)  # simulate latency

    # Final chunk
    final = {
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
    }
    yield f"data: {json.dumps(final)}\n\n"
    yield "data: [DONE]\n\n"


@app.get("/health")
async def health():
    return {"status": "ok", "provider": "mock"}


# ──────────────────────────────────────────────
# Standalone runner
# ──────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
