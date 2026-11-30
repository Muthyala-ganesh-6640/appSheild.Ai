import logging
from typing import Optional, Tuple

import httpx

from app.core.config import get_settings

logger = logging.getLogger("appshield.ai")

SYSTEM_PROMPT = (
    "You are AppShield AI Security Advisor, an objective cybersecurity configuration analyst. "
    "STRICT RULES:\n"
    "1. Use ONLY the verified scan evidence provided in the context. Never invent or fabricate vulnerabilities, headers, certificates, or scores.\n"
    "2. Clearly distinguish confirmed scan findings from general security recommendations.\n"
    "3. Explain any uncertainty or incomplete/unknown/skipped checks transparently.\n"
    "4. Provide plain-English explanations, business impact, prioritized step-by-step remediation, and actionable next steps.\n"
    "5. Never claim a website is 100% secure or describe AppShield AI as a replacement for a professional penetration test."
)


async def generate_ai_response(user_prompt: str) -> Tuple[Optional[str], str]:
    """
    Call the configured AI provider (Ollama by default, or optional Cloud OpenAI-compatible API).
    Returns (response_text_or_None, provider_label). Never raises on AI outage.
    """
    settings = get_settings()
    if not settings.AI_ENABLED:
        return None, "disabled"

    provider = settings.AI_PROVIDER.lower().strip()

    if provider == "cloud" and settings.CLOUD_AI_BASE_URL and settings.CLOUD_AI_API_KEY and settings.CLOUD_AI_MODEL:
        url = f"{settings.CLOUD_AI_BASE_URL.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.CLOUD_AI_API_KEY}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": settings.CLOUD_AI_MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
        try:
            async with httpx.AsyncClient(timeout=settings.AI_TIMEOUT_SECONDS) as client:
                resp = await client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                text = data["choices"][0]["message"]["content"].strip()
                if text:
                    return text, f"cloud:{settings.CLOUD_AI_MODEL}"
        except Exception as exc:
            logger.warning("Cloud AI request failed: %s", exc)
            return None, "fallback"

    # Default: Local Ollama
    ollama_url = f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat"
    ollama_payload = {
        "model": settings.OLLAMA_MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "options": {"temperature": 0.2},
    }
    try:
        async with httpx.AsyncClient(timeout=settings.AI_TIMEOUT_SECONDS) as client:
            resp = await client.post(ollama_url, json=ollama_payload)
            resp.raise_for_status()
            data = resp.json()
            text = (data.get("message") or {}).get("content") or data.get("response") or ""
            text = text.strip()
            if text:
                return text, f"ollama:{settings.OLLAMA_MODEL}"
    except Exception as exc:
        logger.info("Ollama unavailable (%s); using deterministic evidence-based fallback.", exc)

    return None, "fallback"
