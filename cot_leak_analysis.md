# CoT "leak" in Pi session exports — root cause + recreation

**Date:** 2026-09-01 · **Session:** a6b07ac2 (saved-session.jsonl / saved-session.html)

## TL;DR

Two separate things were in that export:

1. **Full plaintext CoT in thinking blocks — from glm-5.3 (zai provider).**
   Pi stores whatever reasoning text a provider returns, verbatim, into
   `thinking` blocks; session file + `/export` HTML render it with no
   redaction. GLM/DeepSeek return CoT in plaintext (`reasoning_content`);
   OpenAI's responses API returns it encrypted, so gpt-5.6 thinking blocks
   only ever contain the allowed summaries (max 180 chars).

2. **gpt-5.6-terra DID visibly "leak" — but via tool-call arguments, not
   reasoning.** Its output collapsed into a 10,751-token degeneration loop
   (line 217) and the garbage was emitted as `edit` tool arguments, then
   persisted + exported verbatim. The loop text reads like internal
   reasoning, so it looks like a CoT leak — but the hidden reasoning stayed
   encrypted (400 reasoning tokens → 138-char summary).

## Evidence (from the actual saved session)

| model | thinking blocks | max block length | what's in it |
|---|---|---|---|
| `zai/glm-5.3` | 34 | **20,518 chars** | **FULL CoT plaintext** (~103k chars) |
| `openai-codex/gpt-5.6-luna` | 50 | 180 | summaries only (`**...**`) |
| `openai-codex/gpt-5.6-terra` | 33 | 161 | summaries only |
| `openai-codex/gpt-5.6-sol` | 5 | 155 | summaries only |

- glm blocks: `thinkingSignature` = literal string `"reasoning_content"`
- gpt-5.6 blocks: `thinkingSignature` = raw reasoning item JSON
  (`{"id":"rs_…","type":"reasoning","content":[],"encrypted_content":"…","summary":[…]}`)

### The degenerate spiral — IS gpt-5.6, in tool-call arguments (not thinking)

The `assistant to=functions.edit 天天中彩票…` spiral the user saw IS in the export,
and it IS from gpt-5.6 — but it is NOT a thinking block. It lives inside a
**toolCall's arguments**:

| line | role | model | content |
|---|---|---|---|
| 217 | assistant | `gpt-5.6-terra` | edit toolCall, args = 41,998 chars of loop garbage (66 malformed "edits") |
| 218 | toolResult | — | validation failure echoing the args (39,466 chars) |
| 219 | assistant | `gpt-5.6-terra` | retry, 2,223 chars remnant (7 edits) → rejected again |
| 221 | assistant | `gpt-5.6-terra` | clean 1-edit recovery |
| 223 | assistant | `gpt-5.6-terra` | **stop=error**: "This content was flagged for possible cybersecurity risk" |

gpt-5.6-terra (usage: 400 reasoning tokens / **10,751 output tokens**) collapsed at
the tool-call boundary while applying a large 66-edit batch. Its output stream
degenerated into a repetition loop — re-emitting tool-call syntax markers with
training-data gambling phrases (天天中彩票/大发快三/彩神争霸) — and that garbage was
streamed as the edit `arguments`. The tool rejected it, the API's safety filter
later flagged the content, and the turn errored. Pi persisted + exported the
malformed arguments verbatim, so the user saw "leaked chain of thought".

**Channel-separation failure:** the loop text reads like internal reasoning
("I as model must leave analysis by making a final message…", "I need create
`assistant to=functions.read`…"). The model's tool-call self-talk — which
normally lives in the hidden/encrypted reasoning stream — spilled into the
VISIBLE output channel (tool args) during the collapse. That's why it looks
like a CoT leak. The actual encrypted reasoning for that turn is only the
138-char summary in the thinking block.

## Root-cause chain (4 layers, all required)

1. **Provider API exposes CoT in plaintext.**
   `zai` (GLM-5.3) and `deepseek` use the OpenAI-compatible chat completions
   API and stream the full reasoning in the `reasoning_content` field of every
   SSE delta. Zhipu/DeepSeek return CoT in plaintext *by design*.

2. **Pi's adapter copies it verbatim into the thinking block.**
   `pi-ai/dist/api/openai-completions.js` (~line 348):
   ```js
   const reasoningFields = ["reasoning_content", "reasoning", "reasoning_text"];
   ...
   const block = ensureThinkingBlock(thinkingSignature); // sig = field name, e.g. "reasoning_content"
   block.thinking += delta;   // ← full CoT appended, no redaction
   ```
   There is no cryptographic signature here — `thinkingSignature` is literally
   the API field name. Compare: Anthropic adapters handle `redacted_thinking`
   → `"[Reasoning redacted]"`, and OpenAI responses adapters only get
   summaries + `encrypted_content` (true CoT stays encrypted). Pi **defers all
   redaction to the API**; if the API sends plaintext, Pi stores plaintext.

3. **Session manager persists content byte-for-byte.**
   `~/.pi/agent/sessions/<dir>/<ts>.jsonl` stores the assistant message
   (including `thinking` blocks) exactly as built. `hideThinkingBlock` in
   settings only toggles TUI *display*, it does not affect storage or export.

4. **HTML export embeds and renders everything.**
   `/export` → `export-html/index.js` base64-embeds ALL session entries
   (`Buffer.from(JSON.stringify(sessionData)).toString("base64")`), and
   `template.js` (line 1249) renders:
   ```html
   <div class="thinking-text">${escapeHtml(block.thinking)}</div>
   ```
   `escapeHtml` is HTML-escaping only — it is NOT content redaction. The `T`
   toggle only CSS-hides the div.

## Why it was misattributed to gpt-5.6

The session mixed glm-5.3 and gpt-5.6. The viewer shows thinking for every
model, and gpt-5.6's summaries (`**Integrating verified endpoint checks**`)
look like reasoning. But the *full* CoT (multi-KB blocks) is 100% glm-5.3.
gpt-5.6's actual CoT stayed inside `encrypted_content` — Pi never decrypts it.

## Recreation (verified end-to-end)

1. Run any OpenAI-compatible reasoning API that returns `reasoning_content`
   (zai/glm-5.3, deepseek, llama.cpp `reasoning_content`, or a mock — see
   `/tmp/pileak/mock_glm_server.py`).
2. Use it as the Pi provider (e.g. `models.json` entry with `api:
   "openai-completions"`).
3. Run a session with thinking enabled → the session JSONL in
   `~/.pi/agent/sessions/` contains the full CoT in `thinking` blocks with
   `thinkingSignature: "reasoning_content"`.
4. `/export` (or `pi --export <session> <out.html>`) → the CoT is embedded in
   the HTML and rendered in `.thinking-text` divs (expandable, default shown).

Reproduced with a local mock in `/tmp/pileak/out.html`:
- session JSONL: `thinkingSignature = "reasoning_content"`, full fake CoT ✅
- HTML export: CoT embedded in session data + rendered by viewer ✅
- identical signature string to the real glm leak ✅

## Impact / notes

- **Not a provider security bypass** — the CoT was already plaintext at the
  API layer for GLM/DeepSeek. Pi is a transparent log; it does not add a
  redaction layer of its own.
- Any session exported (jsonl or html) after using a `reasoning_content`-style
  model contains the full CoT, which may include secrets, PII, or security
  reasoning. Treat exports as sensitive.
- The `thinkingSignature` for openai-codex contains the raw reasoning item
  including `encrypted_content` and the summary texts — also worth treating as
  sensitive (the summaries alone can leak planning intent).
