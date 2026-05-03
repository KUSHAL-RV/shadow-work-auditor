"""
SSE streaming handler.

Forwards streamed responses from the LLM provider chunk-by-chunk,
de-sanitizing placeholder tokens on the fly and collecting the
full response for audit logging.
"""

from __future__ import annotations

import json
import logging
from typing import AsyncGenerator, Dict

import httpx

log = logging.getLogger("streaming")


from sanitizer.engine import sanitize


async def stream_and_desanitize(
    *,
    url: str,
    headers: Dict[str, str],
    body: dict,
    mapping: Dict[str, str],
    scan_response: bool = False,
) -> AsyncGenerator[str, None]:
    """
    Forward a streaming request to the LLM provider and yield
    de-sanitized SSE chunks.  Returns the full collected response
    text via the `.full_response` attribute on the generator
    (accessed after iteration).
    """
    full_response_parts: list[str] = []

    async with httpx.AsyncClient(timeout=120) as client:
        async with client.stream(
            "POST", url, headers=headers, json=body
        ) as resp:
            async for line in resp.aiter_lines():
                if not line:
                    yield "\n"
                    continue

                if line.startswith("data: "):
                    data_str = line[6:]

                    if data_str.strip() == "[DONE]":
                        yield "data: [DONE]\n\n"
                        break

                    try:
                        chunk = json.loads(data_str)
                        delta = (
                            chunk.get("choices", [{}])[0]
                            .get("delta", {})
                            .get("content", "")
                        )
                        if delta:
                            # De-sanitize this chunk
                            clean = _desanitize_chunk(delta, mapping)
                            
                            # Scan for PII in the de-sanitized output if enabled
                            if scan_response:
                                scan_res = sanitize(clean)
                                if scan_res.pii_count > 0:
                                    clean = scan_res.sanitized_text

                            full_response_parts.append(clean)

                            # Rewrite the chunk
                            chunk["choices"][0]["delta"]["content"] = clean
                            yield f"data: {json.dumps(chunk)}\n\n"
                        else:
                            yield f"data: {data_str}\n\n"
                    except (json.JSONDecodeError, IndexError, KeyError):
                        yield f"data: {data_str}\n\n"
                else:
                    yield f"{line}\n"

    # Attach full response as attribute for the caller to read
    stream_and_desanitize.last_full_response = "".join(full_response_parts)


# Module-level attribute to store last full response
stream_and_desanitize.last_full_response = ""  # type: ignore[attr-defined]


def _desanitize_chunk(text: str, mapping: Dict[str, str]) -> str:
    """Replace placeholder tokens with originals in a text chunk."""
    result = text
    for placeholder, original in mapping.items():
        result = result.replace(placeholder, original)
    return result
