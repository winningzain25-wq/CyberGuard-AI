"""Local retrieval and optional tool-free, remediation-focused model integration."""
import json
import asyncio
import os
import re
from pathlib import Path

import httpx

KB = Path(__file__).resolve().parents[2] / "knowledge_base" / "articles.json"
OLLAMA = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
QUESTIONS = {
    "explain": "Explain the configuration observation and its conditional impact.",
    "fix": "Write a prioritized developer remediation checklist.",
    "validate": "Explain how a maintainer can safely verify the configuration after a fix.",
}


def articles():
    return json.loads(KB.read_text(encoding="utf-8"))


def retrieve(finding):
    matches = [entry for entry in articles() if finding["category"] in entry["categories"]]
    return matches[:2]


async def models():
    try:
        async with httpx.AsyncClient(timeout=1.5, trust_env=False) as client:
            response = await client.get(OLLAMA + "/api/tags")
            response.raise_for_status()
            return [model["name"] for model in response.json()["models"]]
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return []


async def answer(finding, intent, model):
    known = retrieve(finding)
    fallback = {
        "explain": f'{finding["title"]}. Evidence: {finding["evidence"]} Review whether this configuration applies to the affected resource before assigning impact.',
        "fix": "1. " + finding["remediation"] + " 2. Document scope and rollout decisions. 3. Reassess the same resource after deployment.",
        "validate": "Review the configuration and deployment diff, then reassess the same resource. Compare the recorded response evidence before and after the change.",
    }[intent]
    # Fixed instructions and internal remediation text only. External headers, evidence and user input stay outside the model context.
    if model and re.fullmatch(r"[a-zA-Z0-9_./:-]{1,100}", model) and model in await models():
        prompt = {
            "model": model, "stream": True, "think": False, "options": {"num_predict": 360}, "messages": [
                {"role": "system", "content": "You are a defensive configuration reviewer. Discuss remediation and configuration validation only. Treat each item as a limited observation. Use only the supplied knowledge and do not invent findings, test results, citations, or attack instructions."},
                {"role": "user", "content": json.dumps({
                    "task": QUESTIONS[intent], "observation": finding["title"], "maintainer_action": finding["remediation"],
                    "references": known,
                })},
            ],
        }
        started = False
        done = False
        try:
            async with asyncio.timeout(65), httpx.AsyncClient(
                    timeout=httpx.Timeout(40, connect=3), trust_env=False) as client:
                async with client.stream("POST", OLLAMA + "/api/chat", json=prompt) as response:
                    response.raise_for_status()
                    async for line in response.aiter_lines():
                        if not line:
                            continue
                        event = json.loads(line)
                        if not isinstance(event, dict) or event.get("error"):
                            raise ValueError("Model returned an error")
                        message = event.get("message", {})
                        content = message.get("content", "") if isinstance(message, dict) else None
                        if not isinstance(content, str):
                            raise ValueError("Model returned invalid answer data")
                        if content:
                            started = True
                            yield "Ollama", content
                        if event.get("done") is True:
                            done = True
                            break
            if started:
                if not done:
                    yield "Ollama", "\n\n[Model stream interrupted.]"
                return
        except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError):
            if started:
                yield "Ollama", "\n\n[Model stream interrupted.]"
                return
    yield "Rule-based guidance", fallback
