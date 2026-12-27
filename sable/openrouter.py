"""OpenRouter client for the Sable agent swarm.

- GET /models: the live model list, cached on disk for 12 hours. Free models are flagged and sorted first.
- POST /chat/completions: one request at a time (single-flight queue), 429 retry with Retry-After / exponential
  backoff, and plain error messages for 401/402/404/5xx. The API key is only ever sent to the OpenRouter base URL.
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .util import env_or_setting, now_iso, truncate

DEFAULT_BASE = "https://openrouter.ai/api/v1"
APP_TITLE = "Sable"
APP_REFERER = "https://github.com/randomcoder789/sable"
MODELS_TTL = 12 * 3600


class OpenRouterError(Exception):
    def __init__(self, message: str, status: int | None = None, kind: str = "error"):
        super().__init__(message)
        self.message = str(message)
        self.status = status
        self.kind = kind


def base_url() -> str:
    env = (os.environ.get("SABLE_OPENROUTER_BASE") or "").strip()
    return (env or DEFAULT_BASE).rstrip("/")


def custom_base() -> bool:
    return bool((os.environ.get("SABLE_OPENROUTER_BASE") or "").strip())


def api_key(settings) -> str:
    """The OpenRouter key: SABLE_OPENROUTER_KEY / OPENROUTER_API_KEY wins, then the saved key (OS key store)."""
    return env_or_setting(settings or {}, "openrouter_key")


def _http(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read(4_000_000)
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(300_000)
        except Exception:  # noqa: BLE001
            pass
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), hdrs, raw


def _err_detail(raw: bytes) -> str:
    text = (raw or b"").decode("utf-8", "replace").strip()
    try:
        j = json.loads(text)
        if isinstance(j, dict):
            err = j.get("error")
            if isinstance(err, dict):
                return truncate(str(err.get("message") or err.get("code") or text), 200)
            if isinstance(err, str):
                return truncate(err, 200)
            if j.get("message"):
                return truncate(str(j.get("message")), 200)
    except Exception:  # noqa: BLE001
        pass
    return truncate(text, 160)


def _is_free(price) -> bool:
    try:
        return float(str(price if price is not None else "1")) == 0.0
    except (TypeError, ValueError):
        return False


def parse_models(payload) -> list:
    rows = payload.get("data") if isinstance(payload, dict) else payload
    out = []
    for m in rows or []:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        pricing = m.get("pricing") if isinstance(m.get("pricing"), dict) else {}
        prompt, completion = pricing.get("prompt"), pricing.get("completion")
        out.append({
            "id": str(m.get("id")), "name": str(m.get("name") or m.get("id")),
            "free": _is_free(prompt) and _is_free(completion),
            "context_length": int(m.get("context_length") or 0) if str(m.get("context_length") or "0").isdigit() else 0,
            "prompt_price": str(prompt if prompt is not None else ""), "completion_price": str(completion if completion is not None else ""),
        })
    out.sort(key=lambda x: (0 if x["free"] else 1, x["name"].lower(), x["id"]))
    return out


def _retry_after(headers: dict, raw: bytes) -> float | None:
    val = (headers or {}).get("retry-after")
    if val:
        try:
            return max(0.0, min(60.0, float(str(val).strip())))
        except (TypeError, ValueError):
            pass
    try:
        j = json.loads((raw or b"").decode("utf-8", "replace"))
        err = j.get("error") if isinstance(j, dict) else None
        if isinstance(err, dict):
            for k in ("retry_after_seconds", "retry_after"):
                if err.get(k) is not None:
                    return max(0.0, min(60.0, float(err.get(k))))
    except Exception:  # noqa: BLE001
        pass
    return None


def extract_json(text: str):
    """Pull the first JSON object or array out of a model reply (tolerates code fences and prose)."""
    if not text:
        return None
    s = str(text).strip()
    if "```" in s:
        parts = s.split("```")
        for part in parts:
            p = part.strip()
            if p.lower().startswith("json"):
                p = p[4:].strip()
            if p[:1] in "{[":
                s = p
                break
    for opener, closer in (("{", "}"), ("[", "]")):
        start = s.find(opener)
        if start < 0:
            continue
        depth, in_str, esc = 0, False, False
        for i in range(start, len(s)):
            ch = s[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    chunk = s[start:i + 1]
                    try:
                        return json.loads(chunk)
                    except Exception:  # noqa: BLE001
                        break
    return None


class OpenRouterClient:
    """Small synchronous client. Thread-safe: chat() calls are serialised through a single-flight lock (a queue)."""

    def __init__(self, settings, data_dir=None, base: str | None = None, timeout: float = 60.0, max_retries: int = 6,
                 backoff: float = 2.0, max_backoff: float = 45.0, sleep=time.sleep):
        self.settings = settings or {}
        self.key = api_key(self.settings)
        self.base = (base or base_url()).rstrip("/")
        self.data_dir = Path(data_dir) if data_dir else None
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.backoff = float(backoff)
        self.max_backoff = float(max_backoff)
        self._sleep = sleep
        self._one = threading.Lock()
        self._jitter = random.Random(7)
        self.stats = {"calls": 0, "chats": 0, "retries": 0, "waited": 0.0, "rate_limits": 0, "errors": 0}

    # ---------------- model list ----------------
    def _cache_file(self) -> Path | None:
        if not self.data_dir:
            return None
        return self.data_dir / "cache" / "openrouter_models.json"

    def cached_models(self) -> dict:
        f = self._cache_file()
        if not f or not f.exists():
            return {"models": [], "fetched_at": None}
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            return {"models": data.get("models") or [], "fetched_at": data.get("fetched_at")}
        except Exception:  # noqa: BLE001
            return {"models": [], "fetched_at": None}

    def _save_models(self, models: list) -> None:
        f = self._cache_file()
        if not f:
            return
        try:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"fetched_at": now_iso(), "models": models}, ensure_ascii=False), encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass

    def _cache_age(self) -> float:
        at = self.cached_models().get("fetched_at")
        if not at:
            return 1e12
        try:
            from datetime import datetime, timezone
            dt = datetime.strptime(str(at)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            return max(0.0, (datetime.now(timezone.utc) - dt).total_seconds())
        except Exception:  # noqa: BLE001
            return 1e12

    def list_models(self, force: bool = False, allow_fetch: bool = True) -> dict:
        cache = self.cached_models()
        fresh = bool(cache["models"]) and self._cache_age() < MODELS_TTL
        if fresh and not force:
            return {"models": cache["models"], "fetched_at": cache["fetched_at"], "cached": True, "note": ""}
        if not allow_fetch:
            return {"models": cache["models"], "fetched_at": cache["fetched_at"], "cached": True, "note": "" if cache["models"] else "Model list not loaded yet."}
        note = ""
        try:
            status, _hdrs, raw = _http("GET", self.base + "/models", {"Accept": "application/json", "X-Title": APP_TITLE}, None, min(self.timeout, 20.0))
            if status != 200:
                raise OpenRouterError("OpenRouter model list returned HTTP %s: %s" % (status, _err_detail(raw)), status, "models")
            models = parse_models(json.loads(raw.decode("utf-8", "replace")))
            if not models:
                raise OpenRouterError("OpenRouter returned an empty model list.", status, "models")
            self._save_models(models)
            return {"models": models, "fetched_at": now_iso(), "cached": False, "note": ""}
        except OpenRouterError as exc:
            note = exc.message
        except Exception as exc:  # noqa: BLE001
            note = "Could not reach OpenRouter: " + truncate(str(exc), 120)
        if cache["models"]:
            return {"models": cache["models"], "fetched_at": cache["fetched_at"], "cached": True, "note": note + " Showing the saved list."}
        raise OpenRouterError(note or "Could not load the model list from OpenRouter. Check the internet connection.", kind="network")

    # ---------------- chat with retry, backoff and queue ----------------
    def chat(self, model: str, messages: list, temperature: float = 0.2, max_tokens: int = 700) -> dict:
        if not self.key:
            raise OpenRouterError("No OpenRouter API key is saved. Add one in Settings.", status=401, kind="no_key")
        if not model:
            raise OpenRouterError("No model is selected.", status=400, kind="model")
        body = json.dumps({"model": model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}).encode("utf-8")
        headers = {"Authorization": "Bearer " + self.key, "Content-Type": "application/json", "Accept": "application/json",
                   "HTTP-Referer": APP_REFERER, "X-Title": APP_TITLE}
        waited, attempts, last_err = 0.0, 0, None
        with self._one:
            while attempts <= self.max_retries:
                attempts += 1
                self.stats["calls"] += 1
                status, hdrs, raw = None, {}, b""
                try:
                    status, hdrs, raw = _http("POST", self.base + "/chat/completions", headers, body, self.timeout)
                except Exception as exc:  # noqa: BLE001
                    last_err = OpenRouterError("Network error talking to OpenRouter: " + truncate(str(exc), 120), kind="network")
                if status == 200:
                    try:
                        data = json.loads(raw.decode("utf-8", "replace"))
                        choice = (data.get("choices") or [{}])[0]
                        content = ((choice or {}).get("message") or {}).get("content")
                        if isinstance(content, list):
                            content = "".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
                        text = str(content or "")
                    except Exception as exc:  # noqa: BLE001
                        last_err = OpenRouterError("OpenRouter returned an unreadable reply: " + truncate(str(exc), 100), status, "bad_reply")
                        break
                    self.stats["chats"] += 1
                    return {"text": text, "model": data.get("model") or model, "usage": data.get("usage") or {}, "id": data.get("id"),
                            "attempts": attempts, "waited": round(waited, 2)}
                detail = _err_detail(raw)
                if status == 429:
                    self.stats["rate_limits"] += 1
                    ra = _retry_after(hdrs, raw)
                    delay = ra if ra is not None else min(self.max_backoff, self.backoff * (2 ** (attempts - 1))) + self._jitter.uniform(0, 0.4)
                    delay = max(0.0, min(60.0, delay))
                    if attempts > self.max_retries:
                        last_err = OpenRouterError("OpenRouter rate limit (429) did not clear after %d tries. %s" % (attempts, detail), 429, "rate_limit")
                        break
                    self.stats["retries"] += 1
                    self.stats["waited"] += delay
                    self._sleep(delay)
                    waited += delay
                    continue
                if status in (401, 403):
                    last_err = OpenRouterError("OpenRouter rejected the API key (HTTP %s). Check the key in Settings. %s" % (status, detail), status, "auth")
                    break
                if status == 402:
                    last_err = OpenRouterError("OpenRouter says this model needs credits (HTTP 402). Pick a free model in Settings or add credits.", status, "credits")
                    break
                if status == 404:
                    last_err = OpenRouterError("OpenRouter did not find that model (HTTP 404). Pick another model in Settings.", status, "model")
                    break
                if status is None or (status and status >= 500):
                    if attempts > self.max_retries:
                        last_err = last_err or OpenRouterError("OpenRouter server error (HTTP %s) after retries. %s" % (status, detail), status, "server")
                        break
                    delay = min(self.max_backoff, self.backoff * (2 ** (attempts - 1))) + self._jitter.uniform(0, 0.4)
                    self.stats["retries"] += 1
                    self.stats["waited"] += delay
                    self._sleep(delay)
                    waited += delay
                    continue
                last_err = OpenRouterError("OpenRouter request failed (HTTP %s): %s" % (status, detail or "no details"), status, "bad_request")
                break
            self.stats["errors"] += 1
            raise last_err or OpenRouterError("OpenRouter request failed.", status, "error")
