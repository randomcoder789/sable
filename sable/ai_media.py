"""Sable AI-media helpers: AI-written-text indicators, image metadata / AI-origin markers,
and a deepfake verification checklist. None of this is proof - each result says so.
"""
from __future__ import annotations

import hashlib
import re
import statistics
import struct
import zlib

from .util import now_iso, truncate

AI_PHRASES = [
    (r"\bdelve(?:s|d|ing)?\b", "delve", 8),
    (r"\btapestry\b", "tapestry", 8),
    (r"\bever[- ]evolving\b", "ever-evolving", 5),
    (r"\b(?:digital|technological|cyber|security|business|modern|threat)\s+landscape\b", "landscape (figurative)", 5),
    (r"\bmoreover\b", "moreover", 4),
    (r"\bfurthermore\b", "furthermore", 3),
    (r"\bpivotal\b", "pivotal", 6),
    (r"\bseamless(?:ly)?\b", "seamless", 5),
    (r"\bleverag(?:e|es|ed|ing)\b", "leverage", 4),
    (r"\brobust\b", "robust", 3),
    (r"\bcomprehensive\b", "comprehensive", 2),
    (r"\b(?:it'?s|it is)\s+important\s+to\s+note\b", "it's important to note", 7),
    (r"\b(?:it'?s|it is)\s+worth\s+noting\b", "it's worth noting", 6),
    (r"\bnavigat(?:e|ing|es|ed)\b", "navigate (figurative)", 3),
    (r"\brealm\b", "realm", 4),
    (r"\bunderscor(?:e|es|ed|ing)\b", "underscore", 4),
    (r"\bfoster(?:s|ed|ing)?\b", "foster", 3),
    (r"\bmyriad\b", "myriad", 6),
    (r"\btestament\b", "testament", 5),
    (r"\bnot\s+only\b[^.\n]{1,40}\bbut\s+also\b", "not only ... but also", 4),
    (r"\bin\s+conclusion\b", "in conclusion", 4),
    (r"\bultimately\b", "ultimately", 2),
    (r"\belevat(?:e|es|ing)\b", "elevate", 3),
    (r"\bunlock(?:s|ing)?\b", "unlock", 3),
    (r"\bempower(?:s|ing)?\b", "empower", 3),
    (r"\bstreamlin(?:e|es|ed|ing)\b", "streamline", 3),
    (r"\bgame[- ]chang(?:er|ing)\b", "game-changer", 5),
    (r"\bcutting[- ]edge\b", "cutting-edge", 4),
    (r"\bholistic\b", "holistic", 4),
    (r"\bsynerg(?:y|ies|istic)\b", "synergy", 5),
    (r"\bparadigm\b", "paradigm", 4),
    (r"\bembark(?:s|ed|ing)?\b", "embark", 4),
    (r"\bunwavering\b", "unwavering", 5),
    (r"\bmeticulous(?:ly)?\b", "meticulous", 4),
    (r"\bintricate\b", "intricate", 3),
    (r"\bprofound\b", "profound", 3),
    (r"\bbeacon\b", "beacon", 4),
    (r"\bcacophony\b", "cacophony", 5),
    (r"\bsymphony\b", "symphony", 3),
]
_PHRASE_RES = [(re.compile(p, re.I), name, w) for p, name, w in AI_PHRASES]
ASSISTANT_PHRASES = [
    (r"\bas an ai(?: language model)?\b", "as an AI language model", 18),
    (r"\bas a large language model\b", "as a large language model", 18),
    (r"\bi'?m sorry,? but i can(?:'t|not)\b", "I'm sorry, but I can't...", 14),
    (r"\bi cannot fulfill\b|\bi can'?t fulfill\b", "I cannot fulfill...", 14),
    (r"\bi hope this helps\b", "I hope this helps", 10),
    (r"\blet me know if you(?:'d| would) like me to\b", "Let me know if you'd like me to...", 10),
    (r"\bcertainly[!,]\s+(?:here|below|i can)\b", "Certainly! Here...", 8),
]
_ASSIST_RES = [(re.compile(p, re.I), name, w) for p, name, w in ASSISTANT_PHRASES]

TEXT_DISCLAIMER = (
    "These are style indicators, not proof. AI text detectors are unreliable, especially on short text. "
    "AI tools can be edited to look human, and humans can write in these styles."
)

DEEPFAKE_CHECKLIST = {
    "intro": "No simple tool can prove a video, voice or image is a deepfake. Use this checklist, slow down, and verify through a second channel.",
    "sections": [
        {"title": "Video", "items": [
            "Look at blinking, lip movement and jaw/teeth edges - are they slightly out of sync or blurred?",
            "Check hair, ears and glasses rims for flicker, halos or warping against the background.",
            "Compare lighting and shadows on the face with the rest of the room.",
            "Look for hands and jewellery merging or changing shape.",
            "Does the head move naturally, or does the face look 'pasted' with a still mask?",
        ]},
        {"title": "Voice and phone calls", "items": [
            "Flat tone, missing breaths, odd pauses, or no background room noise.",
            "Words that sound slightly slurred or robotic, or a voice that never interrupts or reacts naturally.",
            "A request for money, gift cards, passwords or a code - especially with urgency or secrecy.",
            "Hang up and call the person back on a number you already know, or ask a question only they could answer.",
        ]},
        {"title": "Images", "items": [
            "Zoom in on text, logos, signs, hands, ears and glasses - AI images often warp these.",
            "Background lines (tiles, windows, railings) that bend or do not meet.",
            "Skin that is too smooth, hair strands that melt together, or 'too perfect' symmetry.",
            "Use Sable's image check here: it looks for AI generator markers in metadata (but many files have no metadata).",
            "Reverse image search the picture to see where it first appeared.",
        ]},
        {"title": "Context red flags", "items": [
            "Urgency, fear, authority or a secret: 'act now', 'don't tell anyone', 'the boss needs this now'.",
            "The message arrives from a new number, a new account, or a slightly wrong email address.",
            "A 'live' video call that is short, one-way, and refuses a simple live test (turn your head, wave a hand in front of your face, say a random word).",
            "A request that would normally follow a formal process is suddenly being rushed.",
        ]},
        {"title": "What to do", "items": [
            "Stop and verify using a second channel (a known phone number, an in-person check, or the official app).",
            "Never approve a payment, password reset or code request based only on a voice, video or image.",
            "If money was sent, call your bank immediately on its official number.",
            "Report the fake profile or message to the platform and to the person being impersonated.",
        ]},
    ],
}

# ---------- text indicators ----------
def analyze_ai_text(text: str) -> dict:
    text = (text or "").strip()
    words = re.findall(r"[A-Za-z0-9'’\-]+", text)
    word_count = len(words)
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]
    sent_lens = [len(re.findall(r"[A-Za-z0-9'’\-]+", s)) for s in sentences]
    sent_lens = [n for n in sent_lens if n > 0]
    avg = round(sum(sent_lens) / len(sent_lens), 1) if sent_lens else 0.0
    stdev = round(statistics.pstdev(sent_lens), 1) if len(sent_lens) >= 2 else 0.0
    indicators = []
    score = 0

    for rx, name, weight in _PHRASE_RES:
        n = len(rx.findall(text))
        if n:
            gain = weight + (weight // 2 if n >= 3 else 0)
            indicators.append({"name": name, "count": n, "weight": gain,
                               "detail": f"AI-typical phrase '{name}' appears {n}x."})
            score += gain
    for rx, name, weight in _ASSIST_RES:
        n = len(rx.findall(text))
        if n:
            gain = weight * min(n, 2)
            indicators.append({"name": name, "count": n, "weight": gain,
                               "detail": f"Phrase typical of AI assistants: '{name}'."})
            score += gain

    em = text.count("\u2014")
    per100 = (em * 100.0 / word_count) if word_count >= 40 else 0.0
    if word_count >= 40 and per100 >= 1.2:
        gain = min(10, int(round(per100 * 4)))
        indicators.append({"name": "em dashes", "count": em, "weight": gain,
                           "detail": f"{em} em dashes ({per100:.1f} per 100 words)."})
        score += gain
    curly = text.count("\u2019")
    straight = text.count("'")
    if word_count >= 80 and curly >= 2 and curly > straight * 0.6:
        indicators.append({"name": "curly apostrophes", "count": curly, "weight": 4,
                           "detail": "Uses typographic curly apostrophes consistently."})
        score += 4
    if len(sent_lens) >= 6 and avg > 0:
        cv = stdev / avg
        if cv < 0.25:
            indicators.append({"name": "very uniform sentence lengths", "weight": 16,
                               "detail": f"Sentence lengths barely vary (mean {avg} words, spread {stdev}, ratio {cv:.2f})."})
            score += 16
        elif cv < 0.38:
            indicators.append({"name": "uniform sentence lengths", "weight": 10,
                               "detail": f"Sentence lengths vary little (mean {avg} words, spread {stdev}, ratio {cv:.2f})."})
            score += 10

    low_reliability = word_count < 80
    if low_reliability:
        score = int(round(score * 0.65))
        indicators.append({"name": "short text", "weight": 0,
                           "detail": "Under 80 words: the score is reduced because short text is unreliable to judge."})
    score = min(100, int(score))
    if score >= 60:
        label = "Strong AI-style indicators"
    elif score >= 35:
        label = "Some AI-style indicators"
    elif score >= 15:
        label = "A few AI-style indicators"
    else:
        label = "Few or no AI-style indicators"
    indicators.sort(key=lambda i: -i["weight"])
    return {
        "score": score, "label": label, "low_reliability": low_reliability,
        "stats": {
            "words": word_count, "sentences": len(sent_lens), "avg_sentence_words": avg,
            "sentence_length_spread": stdev, "em_dashes": em,
            "unique_words": len({w.lower() for w in words}),
        },
        "indicators": indicators[:20],
        "disclaimer": TEXT_DISCLAIMER,
        "summary": f"{label} ({score}/100). " + ("Style-pattern check only; not proof." if score >= 35 else "No strong AI writing patterns found; not proof either way."),
        "checked_at": now_iso(),
    }


# ---------- image metadata ----------
AI_MARKERS = [
    ("sd_parameters", "Stable Diffusion style generation parameters", 85,
     [r"negative prompt:", r"steps:\s*\d+.*sampler:", r"cfg scale:"]),
    ("generator", "AI image generator name in metadata", 72,
     [r"made with google ai", r"dall[\u00b7\- ]?e\s?[23]?", r"openai", r"midjourney", r"stable diffusion", r"stability ai",
      r"comfyui", r"automatic1111", r"novelai", r"leonardo\.ai", r"ideogram", r"bing image creator",
      r"microsoft designer", r"adobe firefly", r"flux\.1", r"black forest labs", r"dreamstudio", r"nightcafe",
      r"playground ai", r"seaart", r"qwen-image", r"seedream", r"runwayml", r"runway ml", r"luma ai", r"krea ai",
      r"recraft", r"grok", r"imagen \d", r"gemini image", r"nano banana"]),
    ("iptc_ai", "IPTC 'trained algorithmic media' label", 76, [r"trainedalgorithmicmedia"]),
    ("aigc_label", "AIGC (AI-generated content) label", 60, [r"\baigc\b"]),
    ("synthid", "SynthID watermark reference", 60, [r"synthid"]),
    ("generative_edit", "Generative AI editing tool marker", 45,
     [r"generative fill", r"generative expand", r"generative remove", r"firefly"]),
    ("provenance", "Content provenance (C2PA / Content Credentials) data", 20, [r"c2pa", r"content credentials", r"jumbf"]),
]
_MARKER_RES = [(mid, label, weight, [re.compile(p, re.I) for p in pats]) for mid, label, weight, pats in AI_MARKERS]
EXIF_TAGS = {0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime",
             0x013B: "Artist", 0x013C: "HostComputer", 0x8298: "Copyright"}
SOF_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def _u16be(b, o):
    return struct.unpack_from(">H", b, o)[0]


def _parse_tiff(tiff: bytes) -> dict:
    """Read IFD0 ASCII tags from a TIFF/EXIF block. Bounds-checked; returns {} on failure."""
    out = {}
    try:
        if len(tiff) < 8:
            return out
        if tiff[:2] == b"II":
            endian = "<"
        elif tiff[:2] == b"MM":
            endian = ">"
        else:
            return out
        if struct.unpack_from(endian + "H", tiff, 2)[0] != 42:
            return out
        off = struct.unpack_from(endian + "I", tiff, 4)[0]
        if off + 2 > len(tiff):
            return out
        n = struct.unpack_from(endian + "H", tiff, off)[0]
        exif_present = gps_present = False
        for i in range(min(n, 200)):
            e = off + 2 + i * 12
            if e + 12 > len(tiff):
                break
            tag, typ, count = struct.unpack_from(endian + "HHI", tiff, e)
            if tag in (0x8769, 0x8825):
                if tag == 0x8769:
                    exif_present = True
                else:
                    gps_present = True
                continue
            name = EXIF_TAGS.get(tag)
            if not name:
                continue
            size = count
            if typ == 2:
                if size <= 4:
                    raw = tiff[e + 8:e + 8 + size]
                else:
                    voff = struct.unpack_from(endian + "I", tiff, e + 8)[0]
                    raw = tiff[voff:voff + min(size, 600)]
                val = raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
                if val:
                    out[name] = val[:500]
        if exif_present:
            out["_ExifSubIFD"] = True
        if gps_present:
            out["_GPS"] = True
    except Exception:
        pass
    return out


def _parse_png(data: bytes):
    info = {"width": None, "height": None, "text": {}, "xmp": "", "exif": {}}
    pos = 8
    while pos + 8 <= len(data):
        try:
            length = struct.unpack_from(">I", data, pos)[0]
            ctype = data[pos + 4:pos + 8]
            if ctype == b"IEND":
                break
            if length > 4_000_000:
                break
            payload = data[pos + 8:pos + 8 + length]
            if ctype == b"IHDR" and len(payload) >= 8:
                info["width"], info["height"] = struct.unpack_from(">II", payload, 0)
            elif ctype == b"tEXt":
                k, _, v = payload.partition(b"\x00")
                info["text"][k.decode("latin-1", "replace")[:60]] = v.decode("latin-1", "replace")[:2000]
            elif ctype == b"zTXt":
                k, _, rest = payload.partition(b"\x00")
                if rest[:1] == b"\x00":
                    try:
                        info["text"][k.decode("latin-1", "replace")[:60]] = zlib.decompress(rest[1:])[:4000].decode("utf-8", "replace")
                    except Exception:
                        pass
            elif ctype == b"iTXt":
                parts = payload.split(b"\x00", 5)
                if len(parts) >= 5:
                    k = parts[0].decode("latin-1", "replace")[:60]
                    comp_flag = parts[1][:1]
                    txt = parts[5] if len(parts) > 5 else b""
                    try:
                        if comp_flag in (b"\x01", b"\x00\x01"):
                            try:
                                txt = zlib.decompress(txt)
                            except Exception:
                                pass
                        dec = txt.decode("utf-8", "replace")
                    except Exception:
                        dec = ""
                    if k == "XML:com.adobe.xmp":
                        info["xmp"] = (info["xmp"] + dec)[:30000]
                    else:
                        info["text"][k] = dec[:2000]
            elif ctype == b"eXIf":
                info["exif"].update(_parse_tiff(payload))
            pos += 12 + length
        except Exception:
            break
    return info


def _parse_jpeg(data: bytes):
    info = {"width": None, "height": None, "text": {}, "xmp": "", "exif": {}, "comment": ""}
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker in (0xD9, 0xDA):
            break
        seglen = _u16be(data, i + 2)
        if seglen < 2 or i + 2 + seglen > n:
            break
        payload = data[i + 4:i + 2 + seglen]
        if marker in SOF_MARKERS and len(payload) >= 5:
            info["height"], info["width"] = struct.unpack_from(">HH", payload, 1)
        elif marker == 0xE1:
            if payload[:6] == b"Exif\x00\x00":
                info["exif"].update(_parse_tiff(payload[6:]))
            elif payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                info["xmp"] = (info["xmp"] + payload[29:].decode("utf-8", "replace"))[:30000]
        elif marker == 0xFE:
            info["comment"] = payload.decode("utf-8", "replace")[:1000]
        elif marker == 0xE0 and payload[:5] == b"JFIF\x00":
            info["text"]["JFIF"] = "present"
        i += 2 + seglen
    return info


def _parse_webp(data: bytes):
    info = {"width": None, "height": None, "text": {}, "xmp": "", "exif": {}}
    pos = 12
    while pos + 8 <= len(data):
        fourcc = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        payload = data[pos + 8:pos + 8 + size]
        if fourcc == b"VP8X" and len(payload) >= 10:
            info["width"] = 1 + int.from_bytes(payload[4:7], "little")
            info["height"] = 1 + int.from_bytes(payload[7:10], "little")
        elif fourcc == b"VP8 " and len(payload) >= 10:
            info["width"] = struct.unpack_from("<H", payload, 6)[0] & 0x3FFF
            info["height"] = struct.unpack_from("<H", payload, 8)[0] & 0x3FFF
        elif fourcc == b"VP8L" and len(payload) >= 5:
            bits = struct.unpack_from("<I", payload, 1)[0]
            info["width"] = (bits & 0x3FFF) + 1
            info["height"] = ((bits >> 14) & 0x3FFF) + 1
        elif fourcc == b"XMP ":
            info["xmp"] = payload.decode("utf-8", "replace")[:30000]
        elif fourcc == b"EXIF":
            info["exif"].update(_parse_tiff(payload[6:] if payload[:6] == b"Exif\x00\x00" else payload))
        pos += 8 + size + (size & 1)
    return info


def check_image(data: bytes, filename: str = "", max_bytes: int = 14 * 1024 * 1024) -> dict:
    """Inspect an image's metadata and byte markers for AI-generation signs. No network, no upload."""
    checked_at = now_iso()
    if not isinstance(data, (bytes, bytearray)) or not data:
        return {"error": "No image data received.", "checked_at": checked_at}
    data = bytes(data)
    if len(data) > max_bytes:
        return {"error": f"Image is too large ({len(data) // 1024} KB). Limit is {max_bytes // (1024 * 1024)} MB.", "checked_at": checked_at}
    sha256 = hashlib.sha256(data).hexdigest()
    base = {"file_name": filename or "image", "size": len(data), "hashes": {"sha256": sha256}, "checked_at": checked_at}
    ftype = None
    info = {"width": None, "height": None, "text": {}, "xmp": "", "exif": {}, "comment": ""}
    if data[:3] == b"\xff\xd8\xff":
        ftype = "image/jpeg"
        info = _parse_jpeg(data)
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        ftype = "image/png"
        info = _parse_png(data)
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        ftype = "image/gif"
        if len(data) >= 10:
            info["width"], info["height"] = struct.unpack_from("<HH", data, 6)
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        ftype = "image/webp"
        info = _parse_webp(data)
    if not ftype:
        return {**base, "type": "unknown", "verdict": "unsupported", "score": 0, "label": "Unsupported file",
                "summary": "This is not a JPEG, PNG, GIF or WebP image, so Sable cannot read its metadata. It was still fingerprinted (SHA-256 above).",
                "markers": [], "metadata": {}, "findings": [], "notes": ["Only JPEG, PNG, GIF and WebP are supported."],
                "checklist": DEEPFAKE_CHECKLIST}

    # Collect metadata text
    meta_text_parts = []
    for k, v in (info.get("exif") or {}).items():
        if not k.startswith("_"):
            meta_text_parts.append(f"{k}: {v}")
    for k, v in (info.get("text") or {}).items():
        meta_text_parts.append(f"{k}: {v}")
    if info.get("xmp"):
        meta_text_parts.append(info["xmp"][:20000])
    if info.get("comment"):
        meta_text_parts.append(info["comment"])
    meta_text = "\n".join(meta_text_parts)
    # Raw scan, limited to first 2 MB, decoded as latin-1 (binary-safe for keyword search)
    raw_text = data[: 2 * 1024 * 1024].decode("latin-1", "replace")
    haystack_meta = meta_text.lower()
    haystack_raw = raw_text.lower()

    markers = []
    for mid, label, weight, regexes in _MARKER_RES:
        ev = None
        where = None
        for rx in regexes:
            m = rx.search(meta_text) if meta_text else None
            if m:
                ev, where = m.group(0), "metadata"
                break
            m = rx.search(raw_text)
            if m:
                ev, where = m.group(0), "file bytes"
                break
        if ev:
            markers.append({"id": mid, "label": label, "weight": weight, "evidence": truncate(ev, 80), "where": where})
    score = min(100, sum(m["weight"] for m in markers))
    exif_clean = {k: v for k, v in (info.get("exif") or {}).items() if not k.startswith("_")}
    gps_present = bool((info.get("exif") or {}).get("_GPS"))
    software = exif_clean.get("Software")
    camera = " ".join(x for x in (exif_clean.get("Make"), exif_clean.get("Model")) if x)
    png_params = (info.get("text") or {}).get("parameters")
    notes = []
    if not markers and score < 25:
        verdict, label = "no_markers_found", "No AI markers found"
        summary = ("No AI-generation markers were found in the metadata or file bytes. This does NOT prove the image is real: "
                   "metadata is easy to strip or edit, and many AI tools write none.")
    elif score >= 55:
        verdict, label = "ai_markers_found", "AI-generation markers found"
        summary = "AI-generation markers found: " + ", ".join(m["label"] for m in markers if m["weight"] >= 45) + "."
    else:
        verdict, label = "ai_edit_markers", "AI editing markers found"
        summary = "Possible AI editing or provenance markers found: " + ", ".join(m["label"] for m in markers) + ". Check them before trusting the image."

    if not exif_clean and not info.get("xmp") and not (info.get("text") or {}):
        notes.append("No camera, software or provenance metadata found. Social media downloads and AI tools often strip metadata.")
    else:
        notes.append("Metadata can be stripped or faked. Generator markers are strong signs; their absence proves nothing.")
    if gps_present:
        notes.append("GPS location metadata is present (privacy risk when sharing the file).")
    if camera and not markers:
        notes.append("Camera make/model found in metadata: " + truncate(camera, 80) + ". This can be copied or faked by AI tools.")

    findings = []
    if verdict == "ai_markers_found":
        findings.append({"severity": "high", "title": "Image contains AI-generation markers",
                         "detail": "Markers: " + "; ".join(f"{m['label']} ({m['evidence']})" for m in markers if m["weight"] >= 45)[:400],
                         "advice": "Treat this image as AI-generated or AI-edited until proven otherwise. Do not use it as evidence of a real event or person.",
                         "mitre": None, "evidence": ", ".join(m["evidence"] for m in markers[:3]), "rule": "ai_image_generator"})
    elif verdict == "ai_edit_markers":
        findings.append({"severity": "medium", "title": "Image has AI editing or provenance markers",
                         "detail": "Markers: " + "; ".join(f"{m['label']} ({m['evidence']})" for m in markers)[:400],
                         "advice": "Check the provenance details and the source before trusting the image.",
                         "mitre": None, "evidence": ", ".join(m["evidence"] for m in markers[:3]), "rule": "ai_image_edit"})
    if gps_present:
        findings.append({"severity": "low", "title": "Image metadata includes GPS location",
                         "detail": "This photo carries location data.", "advice": "Strip metadata before sharing this image publicly.",
                         "mitre": None, "evidence": "EXIF GPS tag present", "rule": "image_gps"})

    return {
        **base, "type": ftype, "width": info.get("width"), "height": info.get("height"),
        "detail": {"exif": exif_clean, "gps_present": gps_present, "software": software, "camera": camera or None,
                   "png_text_keys": list((info.get("text") or {}).keys())[:12], "xmp_present": bool(info.get("xmp")),
                   "parameters_present": bool(png_params), "exif_fields": len(exif_clean)},
        "markers": markers, "score": score, "verdict": verdict, "label": label, "summary": summary,
        "findings": findings, "notes": notes, "checklist": DEEPFAKE_CHECKLIST,
    }
