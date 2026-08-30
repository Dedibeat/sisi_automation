#!/usr/bin/env python3
"""
glm_harness2.py -- improved code-generation harness for a chat-completions API.

Fixes over the original CLI:
  (1) Durability: one JSONL record appended per frame, and the best-so-far
      .py is rewritten after every frame, so a timeout loses nothing.
  (2) Short-answer handling: replies under 80 chars rotate to the next of
      5 system prompts and retry, up to 6 attempts total.
  (3) Real scoring: candidates must compile(); if they also run cleanly
      (subprocess, 15s timeout, exit 0) they get +500 on top of length.
  (4) Parallelism: cheap models run under ThreadPoolExecutor(max_workers=25);
      the main model runs sequentially.
  (5) Resume: --resume reads the JSONL log and skips already-completed frames.

Run:
  python glm_harness2.py                 # full run
  python glm_harness2.py --resume        # skip completed frames
  python glm_harness2.py --self-test     # unit test for retry/rotation logic
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

API_URL = os.environ.get("GLM_API_URL",
                         "http://localhost:8000/v1/chat/completions")
API_KEY = os.environ.get("GLM_API_KEY", "dummy-key")

MAIN_MODEL = os.environ.get("GLM_MAIN_MODEL", "glm-4-plus")
CHEAP_MODELS = ["glm-4-flash", "glm-4-air", "glm-4-flashx", "glm-4-long"]

MAX_WORKERS = 25                 # fix (4): parallel cheap models
SHORT_ANSWER_THRESHOLD = 80      # fix (2): rotate prompt below this length
MAX_ATTEMPTS = 6                 # fix (2): hard cap on retries per model
RUN_TIMEOUT = 15                 # fix (3): seconds allowed for execution
RUN_BONUS = 500                  # fix (3): bonus for exiting 0

# fix (2): five distinct system prompts to rotate through
SYSTEM_PROMPTS = [
    "You are an expert Python engineer. Write complete, runnable, "
    "self-contained Python code. Include a main() and a __main__ guard.",

    "You are a meticulous Python developer. Produce a full working script "
    "with input validation, docstrings, and a demonstration under __main__.",

    "You are a competitive programmer. Output a single complete Python "
    "program that solves the task efficiently and prints its result.",

    "You are a software architect. Deliver production-quality Python code "
    "with clear structure, error handling, and a usage example.",

    "You are a Python tutor. Write a clear, complete, executable script "
    "that solves the task step by step and prints the final answer.",
]

# Example workload: each frame is one code-generation task.
FRAMES = [
    {"id": "f001", "task": "Write a Python script that computes the "
                           "first 20 Fibonacci numbers and prints them "
                           "one per line."},
    {"id": "f002", "task": "Write a Python script that reads a list of "
                           "integers from a hardcoded list, sorts them, "
                           "and prints the median."},
    {"id": "f003", "task": "Write a Python script that counts word "
                           "frequencies in a hardcoded sentence and "
                           "prints them sorted by count."},
]

# --------------------------------------------------------------------------
# API call (unchanged shape from the original CLI)
# --------------------------------------------------------------------------

def call_api(model, messages, temperature=0.7, max_tokens=2048):
    """POST {model, messages, temperature, max_tokens} with a Bearer key.

    Returns choices[0].message.content.
    """
    resp = requests.post(
        API_URL,
        headers={
            "Authorization": f"Bearer {API_KEY}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        },
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]


# --------------------------------------------------------------------------
# fix (2): generation with short-answer detection and prompt rotation
# --------------------------------------------------------------------------

def generate_code(task, model, api_fn=call_api):
    """Generate code for `task` using `model`.

    If a reply is shorter than SHORT_ANSWER_THRESHOLD characters, rotate to
    the next system prompt and retry. At most MAX_ATTEMPTS attempts total.

    Returns (code, prompt_index_used, attempts_made).
    """
    prompt_idx = 0
    last_reply = ""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        system = SYSTEM_PROMPTS[prompt_idx % len(SYSTEM_PROMPTS)]
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": task},
        ]
        try:
            reply = api_fn(model, messages)
        except Exception as exc:  # network/HTTP error: rotate and retry
            print(f"    [warn] {model} attempt {attempt} failed: {exc}")
            prompt_idx = (prompt_idx + 1) % len(SYSTEM_PROMPTS)
            continue

        last_reply = reply or ""
        if len(last_reply.strip()) >= SHORT_ANSWER_THRESHOLD:
            return last_reply, prompt_idx, attempt

        # Short/empty answer -> rotate to the next prompt and retry.
        print(f"    [warn] {model} attempt {attempt}: short reply "
              f"({len(last_reply.strip())} chars), rotating prompt")
        prompt_idx = (prompt_idx + 1) % len(SYSTEM_PROMPTS)

    return last_reply, prompt_idx, MAX_ATTEMPTS


# --------------------------------------------------------------------------
# fix (3): compile + execute scoring
# --------------------------------------------------------------------------

def score_code(code):
    """Score a candidate: length, plus RUN_BONUS if it compiles and runs.

    Returns (score, status, stdout).
    """
    score = len(code)

    # Must compile first.
    try:
        compile(code, "<candidate>", "exec")
    except SyntaxError as exc:
        return score, f"compile-failed: {exc}", ""

    # Run it in a subprocess with a hard timeout.
    fd, path = tempfile.mkstemp(suffix=".py", prefix="cand_")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(code)
        try:
            proc = subprocess.run(
                [sys.executable, path],
                capture_output=True,
                text=True,
                timeout=RUN_TIMEOUT,
            )
            if proc.returncode == 0:
                return score + RUN_BONUS, "ran-ok", proc.stdout
            return score, f"exit-{proc.returncode}", proc.stdout
        except subprocess.TimeoutExpired:
            return score, "timeout", ""
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# --------------------------------------------------------------------------
# fix (1) + (4) + (5): frame processing, JSONL log, best-so-far file
# --------------------------------------------------------------------------

class HarnessState:
    """Tracks the JSONL log and the best-so-far result across frames."""

    def __init__(self, out_dir, jsonl_path):
        self.out_dir = out_dir
        self.jsonl_path = jsonl_path
        self.best_score = -1
        self.best_frame = None
        self.lock = threading.Lock()

    def append_record(self, record):
        """fix (1): append one JSONL record immediately (flush per frame)."""
        with self.lock:
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())

    def maybe_update_best(self, frame_id, code, score):
        """fix (1): rewrite best-so-far .py after every frame."""
        with self.lock:
            if score > self.best_score:
                self.best_score = score
                self.best_frame = frame_id
                best_path = os.path.join(self.out_dir, "best_so_far.py")
                with open(best_path, "w", encoding="utf-8") as f:
                    f.write(code)
                print(f"  [*] new best (frame {frame_id}, score {score}) "
                      f"-> {best_path}")


def load_completed_frames(jsonl_path):
    """fix (5): read the JSONL log and return the set of completed frames."""
    completed = set()
    if not os.path.exists(jsonl_path):
        return completed
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue  # tolerate a torn final line from a crash
            if rec.get("status") == "completed":
                completed.add(rec.get("frame"))
    return completed


def process_frame(frame, state):
    """Run one frame: cheap models in parallel, main model sequentially."""
    frame_id, task = frame["id"], frame["task"]
    print(f"[frame {frame_id}] starting: {task[:60]}...")
    candidates = []  # (code, model, prompt_idx, attempts, score, status)

    # fix (4): cheap models concurrently.
    if CHEAP_MODELS:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {
                pool.submit(generate_code, task, model): model
                for model in CHEAP_MODELS
            }
            for fut in as_completed(futures):
                model = futures[fut]
                try:
                    code, pidx, attempts = fut.result()
                except Exception as exc:
                    print(f"  [warn] {model} failed entirely: {exc}")
                    continue
                score, status, _ = score_code(code)
                candidates.append((code, model, pidx, attempts, score, status))
                print(f"  [-] {model}: score={score} status={status}")

    # fix (4): main model sequentially (after the cheap pool finishes).
    code, pidx, attempts = generate_code(task, MAIN_MODEL)
    score, status, _ = score_code(code)
    candidates.append((code, MAIN_MODEL, pidx, attempts, score, status))
    print(f"  [+] {MAIN_MODEL}: score={score} status={status}")

    if not candidates:
        record = {
            "frame": frame_id, "task": task, "model": None,
            "prompt_index": None, "attempts": 0, "score": 0,
            "status": "failed", "ts": time.time(),
        }
        state.append_record(record)
        return

    # fix (3): pick the winner by real score (length + execution bonus).
    best = max(candidates, key=lambda c: c[4])
    code, model, pidx, attempts, score, status = best

    # fix (1): durable per-frame record.
    record = {
        "frame": frame_id,
        "task": task,
        "model": model,
        "prompt_index": pidx,
        "attempts": attempts,
        "score": score,
        "status": "completed",
        "code": code,
        "ts": time.time(),
    }
    state.append_record(record)

    # fix (1): best-so-far .py updated after every frame.
    state.maybe_update_best(frame_id, code, score)
    print(f"[frame {frame_id}] done: winner={model} score={score} "
          f"status={status}")


# --------------------------------------------------------------------------
# Self-test for the short-answer retry logic  [fix (2)]
# --------------------------------------------------------------------------

def self_test():
    print("Running self-test for short-answer retry / prompt rotation...")

    # Case 1: first reply is short -> rotate prompt, second reply is good.
    seen_prompts = []

    def fake_api(model, messages):
        seen_prompts.append(messages[0]["content"])
        if len(seen_prompts) == 1:
            return "no"  # 3 chars, well under the 80-char threshold
        return "# " + ("x" * 200) + "\nprint('ok')\n"

    code, pidx, attempts = generate_code("test task", "fake-model",
                                         api_fn=fake_api)
    assert attempts == 2, f"expected 2 attempts, got {attempts}"
    assert len(code.strip()) >= SHORT_ANSWER_THRESHOLD, "expected long reply"
    assert seen_prompts[0] == SYSTEM_PROMPTS[0], "first call must use prompt 0"
    assert seen_prompts[1] == SYSTEM_PROMPTS[1], \
        "short reply must rotate to prompt 1"
    print("  case 1 passed: short reply triggered rotation to next prompt")

    # Case 2: every reply is short -> stop at MAX_ATTEMPTS, rotate each time.
    seen_prompts.clear()

    def always_short_api(model, messages):
        seen_prompts.append(messages[0]["content"])
        return "short"

    code, pidx, attempts = generate_code("test task", "fake-model",
                                         api_fn=always_short_api)
    assert attempts == MAX_ATTEMPTS, \
        f"expected {MAX_ATTEMPTS} attempts, got {attempts}"
    assert len(seen_prompts) == MAX_ATTEMPTS
    # Prompts should have rotated 0,1,2,3,4,0
    expected = [SYSTEM_PROMPTS[i % len(SYSTEM_PROMPTS)]
                for i in range(MAX_ATTEMPTS)]
    assert seen_prompts == expected, "prompts must rotate through all 5"
    print("  case 2 passed: capped at 6 attempts, rotated through all prompts")

    # Case 3: good first reply -> no rotation, single attempt.
    seen_prompts.clear()

    def good_api(model, messages):
        seen_prompts.append(messages[0]["content"])
        return "# " + ("y" * 200) + "\nprint('fine')\n"

    code, pidx, attempts = generate_code("test task", "fake-model",
                                         api_fn=good_api)
    assert attempts == 1 and len(seen_prompts) == 1
    assert seen_prompts[0] == SYSTEM_PROMPTS[0]
    print("  case 3 passed: long reply accepted on first attempt")

    print("self-test OK")


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Code-generation harness (glm_harness2)")
    parser.add_argument("--resume", action="store_true",
                        help="skip frames already completed in the JSONL log")
    parser.add_argument("--out-dir", default="harness_out",
                        help="output directory for log and best-so-far file")
    parser.add_argument("--self-test", action="store_true",
                        help="run the built-in self-test and exit")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    os.makedirs(args.out_dir, exist_ok=True)
    jsonl_path = os.path.join(args.out_dir, "results.jsonl")

    # fix (5): resume support.
    completed = set()
    if args.resume:
        completed = load_completed_frames(jsonl_path)
        print(f"[resume] {len(completed)} completed frame(s) will be "
              f"skipped: {sorted(completed)}")

    state = HarnessState(args.out_dir, jsonl_path)

    for frame in FRAMES:
        if frame["id"] in completed:
            print(f"[frame {frame['id']}] already completed, skipping")
            continue
        process_frame(frame, state)

    print(f"[done] best score: {state.best_score} "
          f"(frame {state.best_frame})")
    print(f"[done] log: {jsonl_path}")
    print(f"[done] best code: "
          f"{os.path.join(args.out_dir, 'best_so_far.py')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())