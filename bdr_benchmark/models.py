"""
Multi-model adapters for BDR benchmark.

Supports:
- Ollama (local models via API)
- MiniMax (cloud API, Anthropic-compatible endpoint)
- OpenAI-compatible APIs (extensible)
"""

import json
import time
import requests
from typing import Callable, Optional


def query_ollama(prompt: str, model: str = "qwen2.5-7b-q4",
                 temperature: float = 0.3, max_tokens: int = 2048,
                 base_url: str = "http://localhost:11434",
                 timeout: int = 120) -> str:
    """Query a local model via Ollama API."""
    try:
        r = requests.post(f"{base_url}/api/chat", json={
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens,
            }
        }, timeout=timeout)
        r.raise_for_status()
        return r.json().get("message", {}).get("content", "")
    except requests.exceptions.RequestException as e:
        return f"ERROR: {e}"


def query_minimax(prompt: str, model: str = "MiniMax-M2.7",
                  api_key: str = "",
                  temperature: float = 0.3, max_tokens: int = 2048,
                  timeout: int = 120) -> str:
    """Query MiniMax API (Anthropic-compatible endpoint)."""
    if not api_key:
        return "ERROR: MiniMax API key not provided"

    try:
        r = requests.post(
            "https://api.minimaxi.com/anthropic/v1/messages",
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            json={
                "model": model,
                "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=timeout,
        )
        if r.status_code == 200:
            blocks = r.json().get("content", [])
            return "".join(
                b.get("text", "") for b in blocks if b.get("type") == "text"
            )
        else:
            return f"ERROR: {r.status_code} {r.text[:200]}"
    except requests.exceptions.RequestException as e:
        return f"ERROR: {e}"


def query_openai_compatible(prompt: str, model: str = "",
                            api_key: str = "",
                            base_url: str = "https://api.openai.com/v1",
                            temperature: float = 0.3, max_tokens: int = 2048,
                            timeout: int = 120) -> str:
    """Query an OpenAI-compatible API endpoint."""
    if not api_key:
        return "ERROR: API key not provided"

    try:
        r = requests.post(
            f"{base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": temperature,
                "max_tokens": max_tokens,
            },
            timeout=timeout,
        )
        if r.status_code == 200:
            choices = r.json().get("choices", [])
            if choices:
                return choices[0].get("message", {}).get("content", "")
            return "ERROR: empty response"
        else:
            return f"ERROR: {r.status_code} {r.text[:200]}"
    except requests.exceptions.RequestException as e:
        return f"ERROR: {e}"


# Model registry
MODEL_REGISTRY = {
    # Ollama local models
    "qwen2.5-7b": {
        "type": "ollama",
        "model": "qwen2.5-7b-q4",
        "description": "Qwen 2.5 7B (quantized, local)",
    },
    "qwen2.5-14b": {
        "type": "ollama",
        "model": "qwen2.5-14b-q4",
        "description": "Qwen 2.5 14B (quantized, local)",
    },
    "qwen3-14b": {
        "type": "ollama",
        "model": "qwen3-14b",
        "description": "Qwen 3 14B (local)",
    },
    "qwen3-32b": {
        "type": "ollama",
        "model": "qwen3-32b",
        "description": "Qwen 3 32B (local)",
    },
    "llama3.1-8b": {
        "type": "ollama",
        "model": "llama3.1:8b",
        "description": "Llama 3.1 8B (local)",
    },
    "mistral-7b": {
        "type": "ollama",
        "model": "mistral:7b",
        "description": "Mistral 7B (local)",
    },
    "gemma2-9b": {
        "type": "ollama",
        "model": "gemma2:9b",
        "description": "Gemma 2 9B (local)",
    },
    "deepseek-r1-8b": {
        "type": "ollama",
        "model": "deepseek-r1:8b",
        "description": "DeepSeek R1 8B (local)",
    },

    # Cloud models
    "MiniMax-M2.7": {
        "type": "minimax",
        "model": "MiniMax-M2.7",
        "description": "MiniMax M2.7 (cloud)",
    },
}


def get_model_query_fn(model_name: str, **kwargs) -> Callable[[str], str]:
    """
    Get a query function for a model by name.

    Returns a callable that takes a prompt string and returns the model response.
    """
    config = MODEL_REGISTRY.get(model_name)
    if not config:
        raise ValueError(f"Unknown model: {model_name}. Available: {list(MODEL_REGISTRY.keys())}")

    model_type = config["type"]
    model_id = config["model"]

    if model_type == "ollama":
        def fn(prompt):
            return query_ollama(prompt, model=model_id, **kwargs)
        return fn

    elif model_type == "minimax":
        api_key = kwargs.pop("api_key", "")
        def fn(prompt):
            return query_minimax(prompt, model=model_id, api_key=api_key, **kwargs)
        return fn

    elif model_type == "openai":
        api_key = kwargs.pop("api_key", "")
        base_url = kwargs.pop("base_url", "https://api.openai.com/v1")
        def fn(prompt):
            return query_openai_compatible(
                prompt, model=model_id, api_key=api_key,
                base_url=base_url, **kwargs
            )
        return fn

    else:
        raise ValueError(f"Unknown model type: {model_type}")


def list_available_models() -> list:
    """List all registered models."""
    return [
        {
            "name": name,
            "type": cfg["type"],
            "model": cfg["model"],
            "description": cfg["description"],
        }
        for name, cfg in MODEL_REGISTRY.items()
    ]


if __name__ == "__main__":
    print("Available Models:")
    print("=" * 60)
    for m in list_available_models():
        print(f"  {m['name']:<20} [{m['type']:<8}] {m['description']}")
