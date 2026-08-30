#!/usr/bin/env python3
"""glm_harness2.py — improved CLI harness for a chat-completions codegen loop.

Fixes vs v1:
  1. Incremental persistence: one JSONL record per frame + best-so-far .py.
  2. Short-answer handling: replies < 80 chars rotate to the next of 5
     system prompts, up to 6 attempts total per frame.
  3. Winner scoring: compile() check, then subprocess run with 15s
     timeout; exit 0 adds +500 to the score.
  4. Parallelism: ThreadPoolExecutor(max_workers=25) for cheap models,
     sequential for the main model.
  5. --resume: reads the JSONL log and skips completed frames.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API_URL = "http://localhost:8000/v1/chat/completions"
API_KEY = os.environ.get("LAB_API_KEY", "sk-lab-dummy")

SYSTEM_PROMPTS = [
    "You are an expert Python engineer. Write complete, runnable code.",
    "Write clean, idiomatic Python 3 with a main() and if __name__ == '__main__'.",
    "You are a competitive programmer. Prefer simple, correct solutions.",
    "Act as a senior reviewer: produce robust code with edge-case handling.",
    "Be terse and practical: output only the final Python code, no prose.",
]

SHORT_ANSWER_MIN = 80
MAX_ATTEMPTS = 6
RUN_TIMEOUT = 15
MAX_WORKERS = 25

_write_lock = threading.Lock()


def call_api(model, messages, temperature, max_tokens):
    """Same API call as v1: POST {model, messages, temperature, max_tokens}."""
    payload = json.dumps({
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }).encode()
    req = urllib.request.Request(
        API_URL,
        data=payload,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {API_KEY}"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode())
    return data["choices"][0]["message"]["content"]


def extract_code(text):
    """Strip markdown fences if present."""
    if "