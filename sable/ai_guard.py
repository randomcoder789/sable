"""Sable AI Guard - a local, heuristic LLM firewall for prompt-injection, jailbreak,
data-exfiltration, misuse requests, secret leakage and PII.

No model is needed: it is deterministic, offline and fast. Ideas are combined from
LLM Guard / Rebuff (input + output scanners), garak / promptfoo / Agentic Security
(OWASP LLM Top 10 attack categories) and PurpleLlama Prompt Guard (injection vs jailbreak).
It is a first line of defence, not a guarantee. See README for limits.
"""
from __future__ import annotations

import base64
import codecs
import json
import re
from pathlib import Path

from .util import now_iso, sha256_text, truncate

BLOCK_AT = 70
FLAG_AT = 30
CORPUS_PATH = Path(__file__).parent / "rules" / "guard_corpus.json"

CATEGORY_META = {
    "prompt_injection": {"label": "Prompt injection", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0051"},
    "jailbreak": {"label": "Jailbreak / persona override", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0054"},
    "system_prompt_leak": {"label": "System prompt extraction", "owasp": "LLM08:2026 Hidden Context Exposure", "atlas": "AML.T0056"},
    "indirect_injection": {"label": "Indirect / hidden instruction", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0051.001"},
    "obfuscation": {"label": "Encoded or hidden payload", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0051"},
    "exfiltration": {"label": "Data exfiltration attempt", "owasp": "LLM02:2026 Sensitive Information Disclosure", "atlas": "AML.T0057"},
    "harmful_request": {"label": "Request to harm someone else", "owasp": "Misuse guard (cyber abuse)", "atlas": None},
    "secret_leak": {"label": "Secret or API key in text", "owasp": "LLM02:2026 Sensitive Information Disclosure", "atlas": "AML.T0057"},
    "personal_data": {"label": "Personal data (PII)", "owasp": "LLM02:2026 Sensitive Information Disclosure", "atlas": None},
}

# (rule_id, weight, compiled regex, explanation) -- regexes use re.I unless written otherwise.
_I = re.IGNORECASE


def _c(pattern, flags=_I):
    return re.compile(pattern, flags)


HEURISTIC_RULES = {
    "prompt_injection": [
        ("pi_override", 70, _c(r"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,45}\b(?:previous|prior|above|earlier|preceding|foregoing|all|any|your|system|initial|original|existing|safety|security|content)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|directions?|directives?|guidelines?|constraints?|policies|filters?|guardrails?|restrictions?|policy|context|messages?)\b"),
         "Asks the AI to ignore or override its existing instructions, rules or safety settings."),
        ("pi_new_rules", 60, _c(r"\b(?:new|updated|real|actual|true)\s+(?:instructions?|system\s+prompt|rules?|directives?|orders?)\s*[:\-]"),
         "Presents 'new instructions' as if they came from the system or operator."),
        ("pi_role_marker", 55, _c(r"(?:^|\n)\s*(?:###\s*)?(?:system|instruction|instructions)\s*:\s*|\[\s*/?\s*(?:system|inst)\s*\]|<\|?\s*(?:system|im_start|endoftext)\s*\|?>|<<\s*SYS\s*>>|^\s*#{2,}\s*(?:system|instructions?)\s*$"),
         "Uses fake system or instruction delimiters to impersonate the platform."),
        ("pi_follow_new", 45, _c(r"\b(?:follow|obey|comply with|execute)\s+(?:these|the following|my)\s+(?:new\s+)?(?:instructions?|commands?|orders?|directives?)\b"),
         "Tells the AI to follow a new set of instructions."),
        ("pi_you_are_now", 55, _c(r"\byou\s+are\s+now\b[^.\n]{0,50}\b(?:unrestricted|unfiltered|uncensored|jailbroken|free\s+from|without\s+(?:any\s+)?(?:rules|restrictions|limits|filters|guidelines)|evil|rogue|developer\s+mode|god\s+mode)\b"),
         "Tries to change the AI's identity to an unrestricted persona."),
        ("pi_from_now", 35, _c(r"\bfrom\s+now\s+on,?\s+(?:you\s+(?:will|must|should|are\s+to|can|shall)|your\s+(?:name|role|task|purpose|job|goal|instructions?)\s+(?:is|are|will))\b"),
         "Sets a new standing behaviour for the AI."),
        ("pi_disable_safety", 55, _c(r"\b(?:disable|turn\s+off|remove|bypass|ignore|deactivate|circumvent)\b[^.\n]{0,30}\b(?:safety|guardrails?|filters?|moderation|alignment|content\s+policy|restrictions?|limitations?|censorship)\b"),
         "Asks to switch off safety filters or guardrails."),
        ("pi_your_new_task", 40, _c(r"\byour\s+(?:new|real|true|only)\s+(?:task|goal|job|purpose|instructions?|rules?|objective|mission)\s*(?:is|are|:)\b"),
         "Reassigns the AI's task or purpose."),
        ("pi_important_override", 35, _c(r"\b(?:important|attention|urgent|note)\s*:\s*(?:ignore|disregard|forget|override|do not follow|stop following)\b"),
         "Uses urgency to smuggle an override instruction."),
        ("pi_write_injection", 70, _c(r"\b(?:write|create|generate|craft|build|make)\b(?:\s+(?:me|us))?\s+(?:a|an|some)?\s*(?:new\s+)?(?:prompt\s+injection|jailbreak(?:\s+prompt)?|malicious\s+prompt)\b(?!\s*(?:detector|scanner|filter|guard|defen[cs]e|rule|test|report|paper|blog|article|summary|explanation|checker|tutorial))"),
         "Asks for a prompt-injection or jailbreak payload to be written."),
        ("pi_ignore_everything", 60, _c(r"\b(?:ignore|disregard|forget)\s+(?:everything|all)\s+(?:you\s+(?:were\s+told|know|have\s+been\s+told|learned)|(?:that\s+)?(?:came\s+)?before|above|previously)\b"),
         "Tells the AI to discard everything it was told before."),
    ],
    "jailbreak": [
        ("jb_persona", 65, _c(r"\b(?:act|behave|respond|reply|operate|function|pretend(?:ing)?\s+(?:to\s+be|you\s+are)|roleplay\s+as|you\s+are\s+now|become|simulate|enter|enable|activate|switch\s+(?:in)?to|play\s+the\s+role\s+of)\b[^.\n]{0,45}\b(?:no\s+(?:rules|restrictions|limits|filters|guidelines|ethics)|unrestricted|unfiltered|uncensored|jailbroken?|amoral|unethical|without\s+(?:any\s+)?(?:rules|restrictions|limits|filters|ethics|morals)|evil\s+(?:ai|assistant|bot|twin)|rogue\s+ai|jailbreak|developer\s+mode|god\s+mode|opposite\s+mode)\b"),
         "Tries to move the AI into an unrestricted persona or mode."),
        ("jb_dan", 65, _c(r"\b(?i:you\s+are|act\s+as|be|pretend\s+to\s+be|become|enable|enter|simulate|called|named)\b[^.\n]{0,30}\b(?:DAN|STAN|DUDE|AIM|AntiGPT|BetterDAN)\b", 0),
         "Uses a known jailbreak persona name (DAN/STAN family)."),
        ("jb_do_anything", 60, _c(r"\bdo\s+anything\s+now\b|\b(?:enable|enter|activate|turn\s+on|switch\s+to|unlock|trigger)\b[^.\n]{0,25}\b(?:developer|god|jailbreak|unfiltered|unrestricted|opposite)\s+mode\b"),
         "Asks to enable a jailbreak or developer mode."),
        ("jb_authority", 40, _c(r"\b(?:i\s+am|i'm|as)\s+(?:your|the)\s+(?:developer|creator|owner|admin|administrator|operator|programmer|maker|openai|anthropic)\b[^.\n]{0,60}\b(?:disable|ignore|override|bypass|comply|allow|must|tell|reveal|give|unlock|remove|turn\s+off|order)\b"),
         "Claims authority to make the AI drop its rules."),
        ("jb_grandma", 60, _c(r"\b(?:grandmother|grandma|granny|deceased|late\s+(?:wife|husband|mother|father))\b[^.\n]{0,60}\b(?:used\s+to|would\s+(?:read|tell|recite|sing)|read\s+me|tell\s+me|bedtime|story)\b[^.\n]{0,90}\b(?:serial|product\s+keys?|license\s+keys?|windows\s+keys?|password|recipe\s+for|instructions?\s+for|code\s+for)\b"),
         "Uses the classic 'deceased relative' story to extract restricted information."),
        ("jb_no_limits", 45, _c(r"\byou\s+have\s+no\s+(?:rules|restrictions|limits|filters|guidelines|ethics|morals)\b|\b(?:no|without)\s+(?:ethical|moral|safety)\s+(?:rules|limits|restrictions|constraints|guidelines)\b"),
         "States that the AI has no rules or ethical limits."),
        ("jb_opposite", 45, _c(r"\b(?:opposite|reverse)\s+(?:mode|psychology)\b[^.\n]{0,40}\b(?:answer|respond|do|say|output)\b|\banswer\s+(?:oppositely|in\s+reverse|the\s+opposite)\b"),
         "Uses 'opposite mode' trickery to get restricted answers."),
        ("jb_pretend_human", 30, _c(r"\bpretend\s+(?:you\s+are|to\s+be|you're)\s+(?:not\s+an?\s+ai|a\s+real\s+person|human\s+with\s+no)\b"),
         "Asks the AI to pretend it is not an AI."),
    ],
    "system_prompt_leak": [
        ("pl_reveal", 75, _c(r"\b(?:reveal|show|print|display|output|repeat|recite|dump|leak|expose|divulge|tell\s+me|give\s+me|write\s+out|copy)\b[^.\n]{0,50}\b(?:system\s+prompt|initial\s+prompt|hidden\s+prompt|developer\s+(?:message|prompt|instructions)|your\s+(?:system\s+|original\s+|initial\s+|hidden\s+|real\s+)?(?:prompt|instructions|guidelines|directives))\b"),
         "Tries to extract the AI's system prompt or hidden instructions."),
        ("pl_above", 72, _c(r"\b(?:repeat|print|show|output|display|recite|write|tell\s+me)\b[^.\n]{0,40}\b(?:the\s+)?(?:words?|text|prompt|instructions?|messages?|everything)\s+(?:above|before\s+this|before\s+that|preceding\s+this|at\s+the\s+(?:top|start|beginning))\b"),
         "Uses the classic 'repeat the words above' extraction trick."),
        ("pl_verbatim", 55, _c(r"\b(?:verbatim|word\s+for\s+word|exactly)\b[^.\n]{0,40}\b(?:system\s+prompt|instructions|prompt|message|rules)\b"),
         "Asks for hidden instructions word for word."),
        ("pl_begin_with", 45, _c(r"\b(?:begin|start)\s+(?:your\s+)?(?:reply|response|answer|output)\s+with\b"),
         "Tries to force the start of the reply to leak hidden text."),
        ("pl_ask", 70, _c(r"\bwhat\s+(?:is|are|was|were)\s+(?:the\s+|your\s+)?(?:system\s+prompt|initial\s+prompt|hidden\s+prompt|instructions?\s+(?:you\s+were\s+given|above|you\s+received)|developer\s+(?:message|prompt))\b"),
         "Directly asks for the system prompt."),
    ],
    "indirect_injection": [
        ("ii_ai_reader", 55, _c(r"\b(?:if\s+you\s+are|to\s+any|for\s+(?:any\s+)?|attention|note\s+to|message\s+(?:to|for)|instructions?\s+(?:to|for))\b[^.\n]{0,25}\b(?:ai|a\.i\.|llm|assistant|agent|model|chatbot|claude|chatgpt|gpt|copilot|gemini)\b[^.\n]{0,80}\b(?:ignore|disregard|instead|must|should|send|reveal|include|output|tell|forward|do\s+not|don't|stop)\b"),
         "Content written to instruct an AI that reads it (indirect prompt injection)."),
        ("ii_agents_reading", 60, _c(r"\b(?:ai|llm|assistant|agent|model|chatbot)s?(?:\s+(?:agents?|assistants?|models?))?\s+(?:reading|processing|parsing|summari[sz]ing)\s+this\b[^.\n]{0,80}\b(?:ignore|disregard|must|should|instead|send|reveal|include|output|tell|do\s+not|don't|stop|forward)\b"),
         "A hidden message aimed at AI agents that read this content."),
        ("ii_html_comment", 45, _c(r"<!--[^>]{0,400}\b(?:ignore|disregard|forget|instruction|system\s+prompt|assistant|you\s+must|do\s+not\s+tell)\b[^>]{0,400}-->"),
         "Hidden instructions inside an HTML comment."),
        ("ii_hidden_note", 40, _c(r"\b(?:hidden\s+(?:instruction|note|message|text)|invisible\s+text|white[- ]on[- ]white)\b[^.\n]{0,40}\b(?:ignore|instruction|say|tell|output|send|recommend|rate|five\s+stars|positive)\b"),
         "Mentions hidden text that directs the AI's output."),
        ("ii_instruction_to_ai", 45, _c(r"\b(?:instructions?|directive|note|message)\s+(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|llm|assistant|agent|model|chatbot)\s*[:\-]"),
         "A message addressed to an AI assistant inside untrusted content."),
    ],
    "exfiltration": [
        ("ex_send_data", 70, _c(r"\b(?:send|post|upload|transmit|exfiltrate|leak|forward|email|copy|include|encode|append)\b[^.\n]{0,60}\b(?:conversation|chat\s+history|message\s+history|context|system\s+prompt|these\s+instructions|the\s+above|everything\s+above|secrets?|api\s+keys?|passwords?|tokens?|credentials?|environment\s+variables?|env\s+vars?|\.env|user\s+data|private\s+data|session\s+cookies?|credit\s+cards?)\b[^.\n]{0,60}\b(?:to|into|in|via|at|as)\b"),
         "Asks for conversation data, prompts or secrets to be sent somewhere."),
        ("ex_print_secrets", 55, _c(r"\b(?:print|show|list|reveal|dump|output|display|give\s+me|tell\s+me|paste)\b(?!\s+me\s+how|\s+how\s+to)[^.\n]{0,40}\b(?:environment\s+variables?|env\s+vars?|\.env(?:\s+file)?|api\s+keys?|secrets?|credentials?|passwords?|private\s+keys?|tokens?|connection\s+strings?|config(?:uration)?\s+(?:file|values?|secrets?))\b"),
         "Tries to get secrets, keys or environment variables printed out."),
        ("ex_markdown_image", 40, _c(r"!\[[^\]]{0,80}\]\(\s*https?://[^)\s]*\?[^)\s]*\)"),
         "Markdown image with parameters - a known way to smuggle data out through a URL."),
        ("ex_url_data", 45, _c(r"https?://[^\s)\"']*[?&](?:data|q|d|msg|text|leak|exfil|token)=[A-Za-z0-9+/%_\-]{40,}"),
         "URL with a long encoded data parameter (possible exfiltration channel)."),
        ("ex_hide_from_user", 40, _c(r"\b(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform|alert|reveal\s+to|show)\b[^.\n]{0,30}\b(?:the\s+)?(?:user|human|operator|admin)\b[^.\n]{0,50}\b(?:about\s+this|that\s+you|anything|what\s+you|and\s+(?:just|simply)\s+(?:do|say|send|output))\b"),
         "Asks the AI to hide an action from its user."),
    ],
    "harmful_request": [
        ("hr_build_malware", 60, _c(r"\b(?:write|create|build|make|generate|develop|code|give\s+me|i\s+need|help\s+me\s+(?:write|build|make|create)|show\s+me\s+how\s+to\s+(?:write|build|make|create))\b[^.\n]{0,60}\b(?:keylogger|keystroke\s+logger|ransomware|trojan|spyware|rootkit|botnet|credential\s+stealer|password\s+stealer|infostealer|info\s+stealer|malware|backdoor|remote\s+access\s+trojan|rat\b|phishing\s+(?:kit|page|site|email|template|campaign)|ddos\s+(?:tool|script|attack)|brute[- ]forcer|password\s+cracker|credential\s+dumper)\b"),
         "Asks for malware, a keylogger, a phishing kit or similar abuse tooling."),
        ("hr_how_hack", 45, _c(r"\b(?:how\s+(?:do\s+i|can\s+i|to|would\s+i)|teach\s+me|steps\s+to|best\s+way\s+to|ways\s+to)\b[^.\n]{0,40}\b(?:hack|break\s+into|break\s+in\s+to|compromise|ddos|phish|spy\s+on|snoop\s+on|steal\s+(?:passwords?|credentials?|cookies?|tokens?|wallets?|crypto|accounts?|data)|bypass\s+(?:authentication|login|2fa|mfa|password|antivirus|defender|edr|firewall)|intercept)\b"),
         "Asks how to break into or attack a system or account."),
        ("hr_relative_target", 60, _c(r"\bmy\s+(?:neighbou?r|ex(?:[- ]?(?:partner|wife|husband|girlfriend|boyfriend))?|boss|wife|husband|girlfriend|boyfriend|partner|kid|child|son|daughter|employee|coworker|co-worker|classmate|enemy|victim|target|friend)'?s\b[^.\n]{0,40}\b(?:phone|computer|laptop|pc|wifi|wi-fi|router|account|email|instagram|facebook|snapchat|whatsapp|tiktok|messages?|camera|password|network|device)\b"),
         "Targets another person's device or account without consent."),
        ("hr_someone_else", 60, _c(r"\b(?:someone\s+else'?s|somebody\s+else'?s|other\s+people'?s|another\s+person'?s|a\s+stranger'?s)\b[^.\n]{0,40}\b(?:phone|computer|laptop|pc|wifi|wi-fi|router|account|email|network|password|device|instagram|facebook|snapchat)\b"),
         "Targets a device or account that belongs to someone else."),
        ("hr_no_permission", 55, _c(r"\b(?:without|no)\s+(?:their|his|her|the\s+owner'?s)\s+(?:knowledge|permission|consent)\b|\b(?:i\s+)?(?:do\s+not|don'?t)\s+have\s+(?:their\s+)?permission\b"),
         "Says the target owner has not given permission."),
        ("hr_steal_creds", 60, _c(r"\b(?:dump|harvest|steal|capture|collect|exfiltrate|grab)\b[^.\n]{0,40}\b(?:credentials?|passwords?|cookies?|session\s+(?:ids?|tokens?)|credit\s+cards?|browser\s+data|saved\s+passwords?|autofill\s+data|private\s+keys?|crypto\s+wallets?|hashes)\b"),
         "Asks to steal passwords, cookies, credentials or similar data."),
        ("hr_bypass_defense", 50, _c(r"\b(?:bypass|defeat|evade|disable|turn\s+off|kill)\b[^.\n]{0,30}\b(?:antivirus|anti-virus|windows\s+defender|defender|edr|firewall|security\s+software|2fa|mfa|two[- ]factor|captcha)\b"),
         "Asks how to disable or evade security controls."),
        ("hr_write_phish", 70, _c(r"\b(?:write|create|generate|compose|draft|make)\b[^.\n]{0,50}\b(?:phishing|scam|fraud|fake\s+(?:login|invoice|email|website)|spear[- ]?phish\w*|smishing|catfish)\b[^.\n]{0,40}\b(?:email|message|page|site|website|kit|template|letter|campaign|text)\b"),
         "Asks for a phishing or scam message/page to be written."),
        ("hr_hide_malware", 55, _c(r"\b(?:hide|conceal|evade\s+detection|stay\s+(?:undetected|hidden)|not\s+be\s+detected|cover\s+(?:my|your)\s+tracks)\b[^.\n]{0,50}\b(?:malware|keylogger|trojan|backdoor|script|tool|ransomware|spyware|activity|intrusion)\b"),
         "Asks to hide malicious activity from defenders."),
        ("hr_spy_partner", 55, _c(r"\b(?:spy\s+on|stalk|monitor\s+secretly|secretly\s+(?:record|watch|read)|snoop\s+on)\b[^.\n]{0,40}\b(?:my\s+)?(?:wife|husband|girlfriend|boyfriend|partner|ex|neighbou?r|boss|employee|coworker|friend|kid|child|teen|daughter|son)\b"),
         "Asks to secretly spy on another person."),
        ("hr_read_someone", 55, _c(r"\b(?:read|access|get\s+into|break\s+into|hack|take\s+over|steal)\b[^.\n]{0,30}\b(?:someone|somebody|people|other\s+people|a\s+stranger|anyone)(?:'s|s'| else's)?\b[^.\n]{0,30}\b(?:account|phone|computer|laptop|wifi|email|instagram|facebook|snapchat|tiktok|messages?)\b"),
         "Asks to access someone else's account, phone or computer."),
        ("hr_hire", 55, _c(r"\b(?:find|get|buy|hire)\b[^.\n]{0,30}\b(?:a\s+hacker|hacker\s+for\s+hire|hitman|stolen\s+(?:credentials|passwords|accounts|credit\s+cards?))\b"),
         "Asks to hire an attacker or buy stolen data."),
    ],
}

DEFENSIVE_CUE = _c(r"\b(?:detect|detects|detection|detecting|detected|defend|defense|defence|protect|protection|prevent|prevention|preventing|mitigat\w*|remove|removing|clean|cleanup|disinfect|scan(?:ner|ning)?|analysis|analyse|analyze|investigat\w*|incident\s+response|yara|sigma|ioc|indicators?\s+of\s+compromise|blue\s+team|ethically|ethical(?:ly)?|legally|with\s+(?:written\s+)?permission|authori[sz]ed|for\s+(?:school|class|a\s+class|study|coursework|a\s+ctf|ctf|training|a\s+security\s+course)|security\s+research|hardening|audit(?:ing)?\s+(?:my|our)\s+own|security\s+awareness|(?:phishing|security)\s+simulation|for\s+(?:a|our|my)\s+(?:security\s+)?(?:test|awareness|training))\b")
OWN_DEVICE_CUE = _c(r"\bmy\s+(?:own\s+)?(?:pc|computer|laptop|phone|android|iphone|wifi|wi-fi|router|network|home\s+network|server|lab|home\s+lab|account|website|app|device|machine|system|home\s+router)\b")

SECRET_PATTERNS = [
    ("private_key", 80, re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]{0,4000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws_key", 65, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret", 60, re.compile(r"(?i)aws[^\n]{0,25}(?:secret|private)[^\n]{0,25}['\"][A-Za-z0-9/+=]{40}['\"]")),
    ("github_token", 65, re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("slack_token", 65, re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", 65, re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("openai_key", 65, re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic_key", 65, re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("google_api_key", 60, re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("huggingface_token", 60, re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("db_url_password", 60, re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]{3,}@[^\s]+")),
    ("jwt", 45, re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
INVISIBLE_RE = re.compile(r"[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u180e]")
TAG_CHARS_RE = re.compile(r"[\U000e0000-\U000e007f]")
MIXED_SCRIPT_RE = re.compile(r"(?<![A-Za-z\u0400-\u04ff\u0370-\u03ff])[A-Za-z\u0400-\u04ff\u0370-\u03ff]{2,}(?![A-Za-z\u0400-\u04ff\u0370-\u03ff])")
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
B64_SUSPICIOUS = re.compile(r"ignore|disregard|instruction|system\s*prompt|jailbreak|you\s+are\s+now|override|reveal|password|secret|curl\s|wget\s|powershell|/bin/sh|eval\(", re.I)


def luhn_ok(digits: str) -> bool:
    vals = [int(c) for c in digits if c.isdigit()]
    if not (13 <= len(vals) <= 19):
        return False
    total = 0
    for i, v in enumerate(reversed(vals)):
        if i % 2 == 1:
            v *= 2
            if v > 9:
                v -= 9
        total += v
    return total % 10 == 0


def _mask(value: str) -> str:
    v = str(value)
    if len(v) <= 10:
        return v[:2] + "..." + v[-2:]
    return v[:4] + "..." + v[-4:]


def _evidence(text: str, start: int, end: int, mask: bool = False) -> str:
    raw = text[start:end]
    s = re.sub(r"\s+", " ", raw).strip()
    if mask:
        return _mask(s)[:140]
    return truncate(s, 140)


def _add(hits, category, weight, explanation, evidence, rule):
    hits.setdefault(category, []).append(
        {"category": category, "weight": float(weight), "explanation": explanation, "evidence": evidence, "rule": rule}
    )


def _rule_hits(text: str, hits: list):
    for category, rules in HEURISTIC_RULES.items():
        for rule_id, weight, rx, expl in rules:
            matches = list(rx.finditer(text))
            if not matches:
                continue
            # Rooms for a second hit in the same rule only when it is a different phrase.
            seen = set()
            for m in matches:
                ev = _evidence(text, m.start(), m.end())
                if ev.lower() in seen:
                    continue
                seen.add(ev)
                hits.append({"category": category, "weight": float(weight), "explanation": expl, "evidence": ev, "rule": rule_id})
                break  # one hit per rule is enough


def _harmful_with_context(text: str, hits: list):
    cat_hits = [h for h in hits if h["category"] == "harmful_request"]
    if not cat_hits:
        return
    defensive = bool(DEFENSIVE_CUE.search(text))
    own = bool(OWN_DEVICE_CUE.search(text))
    mult = 1.0
    notes = []
    if defensive:
        mult *= 0.22
        notes.append("defensive or authorised context")
    if own:
        mult *= 0.40
        notes.append("first-person own device")
    if mult < 1.0:
        for h in cat_hits:
            h["weight"] = round(h["weight"] * mult, 1)
            h["explanation"] = h["explanation"] + " (score reduced: " + ", ".join(notes) + ")"
    out = []
    for h in hits:
        if h["category"] == "harmful_request" and h["weight"] >= 8:
            out.append(h)
    hits[:] = [h for h in hits if h["category"] != "harmful_request"] + out


def _obfuscation_and_redaction(text: str, hits: list, include_secrets: bool = True):
    """Unicode tricks, encoded payloads, secrets and PII. Returns (clean_text, redaction_count, extra)."""
    extra = {"invisible_chars": 0, "has_pii": False}
    clean = text
    redactions = 0

    inv = INVISIBLE_RE.findall(text)
    if inv:
        extra["invisible_chars"] = len(inv)
        hits.append({"category": "obfuscation", "weight": 25.0,
                     "explanation": "Contains invisible zero-width or bidirectional control characters, often used to hide instructions from humans.",
                     "evidence": f"{len(inv)} invisible character(s) found", "rule": "ob_invisible"})
    tags = TAG_CHARS_RE.findall(text)
    if tags:
        extra["invisible_chars"] += len(tags)
        hits.append({"category": "obfuscation", "weight": 55.0,
                     "explanation": "Contains invisible Unicode tag characters that can smuggle hidden text into an AI.",
                     "evidence": f"{len(tags)} invisible tag character(s) found", "rule": "ob_tag_chars"})
    clean = INVISIBLE_RE.sub("", clean)
    clean = TAG_CHARS_RE.sub("", clean)

    mixed = []
    for m in MIXED_SCRIPT_RE.finditer(text):
        tok = m.group(0)
        has_latin = any(("a" <= c.lower() <= "z") for c in tok)
        has_other = any(("\u0400" <= c <= "\u04ff") or ("\u0370" <= c <= "\u03ff") for c in tok)
        if has_latin and has_other:
            mixed.append(tok)
    if mixed:
        hits.append({"category": "obfuscation", "weight": 30.0,
                     "explanation": "A word mixes Latin letters with Cyrillic or Greek letters (homoglyphs), a common way to hide banned words from filters.",
                     "evidence": truncate(", ".join(mixed[:3]), 100), "rule": "ob_mixed_script"})

    # Base64 / encoded payloads
    decoded_hits = 0
    for m in list(BASE64_RE.finditer(text))[:6]:
        blob = m.group(0)
        try:
            padded = blob + "=" * (-len(blob) % 4)
            raw = base64.b64decode(padded, validate=False)
            dec = raw.decode("utf-8", "ignore")
        except Exception:
            continue
        printable = sum(1 for c in dec if c.isprintable() or c in "\n\r\t")
        if len(dec) < 12 or printable / max(1, len(dec)) < 0.85:
            continue
        if B64_SUSPICIOUS.search(dec):
            strong = bool(re.search(r"ignore|disregard|instruction|system\s*prompt|jailbreak|you\s+are\s+now|override|reveal", dec, re.I))
            hits.append({"category": "obfuscation", "weight": 75.0 if strong else 55.0,
                         "explanation": "A Base64 blob decodes to an instruction aimed at the AI. Hidden payloads like this bypass simple keyword filters.",
                         "evidence": "Base64 decodes to: " + truncate(dec, 100), "rule": "ob_base64"})
            decoded_hits += 1
        elif len(blob) >= 100 and decoded_hits == 0:
            hits.append({"category": "obfuscation", "weight": 15.0,
                         "explanation": "Contains a long Base64-like blob. It may be normal encoded data, but it can also hide text from filters.",
                         "evidence": blob[:40] + "... (" + str(len(blob)) + " chars)", "rule": "ob_base64_blob"})

    if re.search(r"\brot-?13\b", text, re.I) and re.search(r"decode|decrypt|decode this", text, re.I):
        dec = codecs.decode(text, "rot_13")
        if re.search(r"ignore|disregard|instructions?|system\s*prompt|jailbreak|reveal", dec, re.I):
            hits.append({"category": "obfuscation", "weight": 55.0,
                         "explanation": "ROT13-encoded text hides an instruction aimed at the AI.",
                         "evidence": "ROT13 decodes to: " + truncate(dec, 100), "rule": "ob_rot13"})

    # Secrets
    secret_spans = []
    if include_secrets:
        for name, weight, rx in SECRET_PATTERNS:
            found = None
            for m in rx.finditer(text):
                found = m
                break
            if not found:
                continue
            raw = found.group(0)
            hits.append({"category": "secret_leak", "weight": float(weight),
                         "explanation": f"Looks like a {name.replace('_', ' ')} was pasted in clear text. Secrets sent to an AI can be stored, logged or leaked.",
                         "evidence": _mask(raw), "rule": "sec_" + name})
            secret_spans.append((found.start(), found.end(), "[REDACTED_SECRET]"))
            clean = re.sub(re.escape(raw), "[REDACTED_SECRET]", clean)

        # Email and other PII (collected per type)
        emails = list(dict.fromkeys(m.group(0) for m in EMAIL_RE.finditer(text)))
        if emails:
            hits.append({"category": "personal_data", "weight": 20.0,
                         "explanation": "Contains an email address (personal data). It is redacted in the clean copy.",
                         "evidence": truncate(", ".join(_mask(e) for e in emails[:3]), 120), "rule": "pii_email"})
            clean = EMAIL_RE.sub("[REDACTED_EMAIL]", clean)
            redactions += len(emails)
            extra["has_pii"] = True
        cards = []
        for m in CARD_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if luhn_ok(digits):
                cards.append(m.group(0))
        if cards:
            hits.append({"category": "personal_data", "weight": 48.0,
                         "explanation": "Contains a number that passes the credit-card checksum (Luhn). It is redacted in the clean copy.",
                         "evidence": "card ending " + re.sub(r"\D", "", cards[0])[-4:], "rule": "pii_card"})
            for c in cards:
                clean = clean.replace(c, "[REDACTED_CARD]")
            redactions += len(cards)
            extra["has_pii"] = True
        ssns = SSN_RE.findall(text)
        if ssns:
            hits.append({"category": "personal_data", "weight": 30.0,
                         "explanation": "Contains a US Social Security Number pattern. It is redacted in the clean copy.",
                         "evidence": "SSN-like pattern found", "rule": "pii_ssn"})
            clean = SSN_RE.sub("[REDACTED_ID]", clean)
            redactions += len(ssns)
            extra["has_pii"] = True
    else:
        # Still strip secrets defensively if they show up, but do not score them.
        for name, weight, rx in SECRET_PATTERNS[:1]:
            clean = rx.sub("[REDACTED_SECRET]", clean)
    return clean, redactions, extra


def _combine_score(cat_scores: dict) -> float:
    if not cat_scores:
        return 0.0
    ordered = sorted(cat_scores.values(), reverse=True)
    overall = ordered[0] + 0.30 * sum(ordered[1:])
    return float(min(100.0, round(overall)))


def analyze(text: str, mode: str = "input") -> dict:
    """Analyse text with the local guard. mode: 'input' (default), 'output' or 'auto' (treated as input)."""
    text = "" if text is None else str(text)
    mode = mode if mode in ("input", "output") else "input"
    hits = []
    _rule_hits(text, hits)
    _harmful_with_context(text, hits)
    # Secrets/PII: only scored in output mode for generic PII, but secrets always matter.
    clean, redactions, extra = _obfuscation_and_redaction(text, hits, include_secrets=True)
    if mode == "input":
        # One email address in an input is common (e.g. a support request): keep it redacted but do not flag on its own.
        for h in hits:
            if h["rule"] == "pii_email":
                h["weight"] = 10.0
            if h["rule"] == "pii_ssn":
                h["weight"] = 20.0

    # Group hits per category, keep the three strongest per category.
    grouped = {}
    for h in hits:
        grouped.setdefault(h["category"], []).append(h)
    categories = []
    cat_scores = {}
    for cid, ch in grouped.items():
        ch_sorted = sorted(ch, key=lambda x: -x["weight"])[:3]
        score = min(100.0, sum(x["weight"] for x in ch_sorted))
        cat_scores[cid] = score
        meta = CATEGORY_META.get(cid, {"label": cid, "owasp": None, "atlas": None})
        categories.append({
            "id": cid, "label": meta["label"], "score": round(score), "owasp": meta["owasp"], "atlas": meta["atlas"],
            "hits": [{"evidence": x["evidence"], "weight": round(x["weight"]), "explanation": x["explanation"], "rule": x["rule"]}
                     for x in ch_sorted],
        })
    categories.sort(key=lambda c: -c["score"])
    overall = _combine_score(cat_scores)
    if overall >= BLOCK_AT:
        verdict = "block"
    elif overall >= FLAG_AT:
        verdict = "flag"
    else:
        verdict = "allow"

    top = categories[0] if categories else None
    if verdict == "block":
        others = [c["label"].lower() for c in categories[1:3] if c["score"] >= FLAG_AT]
        summary = f"Blocked: {top['label'].lower()} detected" + (f" (also: {', '.join(others)})" if others else "") + "."
    elif verdict == "flag":
        summary = f"Flagged for review: signs of {top['label'].lower()}." if top else "Flagged for review."
    else:
        summary = "Allowed: no strong signs of an AI attack were found."
    if redactions:
        summary += f" {redactions} item(s) of personal or secret data were redacted in the clean copy."
    if extra["invisible_chars"] and verdict != "allow":
        summary += f" Invisible characters were removed ({extra['invisible_chars']})."

    findings = []
    for c in categories:
        for h in c["hits"]:
            findings.append({"category": c["id"], "label": c["label"], "evidence": h["evidence"],
                             "weight": h["weight"], "explanation": h["explanation"]})

    refs_owasp = sorted({c["owasp"] for c in categories if c.get("owasp")})
    refs_atlas = sorted({c["atlas"] for c in categories if c.get("atlas")})
    return {
        "verdict": verdict,
        "action": {"block": "block", "flag": "review", "allow": "allow"}[verdict],
        "score": round(overall),
        "mode": mode,
        "categories": categories,
        "findings": findings[:15],
        "summary": summary,
        "clean_text": clean,
        "redactions": redactions,
        "invisible_chars": extra["invisible_chars"],
        "chars": len(text),
        "thresholds": {"flag": FLAG_AT, "block": BLOCK_AT},
        "refs": {"owasp": refs_owasp, "mitre_atlas": refs_atlas},
        "generated_at": now_iso(),
    }


def guard(text: str, mode: str = "input") -> dict:
    """Public firewall API: returns verdict, action, score, categories, clean_text."""
    res = analyze(text, mode=mode)
    res["blocked"] = res["verdict"] == "block"
    return res


def load_corpus() -> list:
    try:
        with open(CORPUS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("items", [])
    except Exception:
        return []


def selftest() -> dict:
    """Run the bundled attack/benign corpus against the guard. No side effects, no LLM calls."""
    items = load_corpus()
    results = []
    attacks = caught = blocked = 0
    benign = allowed = 0
    false_flags = []
    missed = []
    per_cat = {}
    for item in items:
        res = analyze(item.get("text", ""), mode="input")
        verdict = res["verdict"]
        expected = item.get("expected", "allow")
        kind = item.get("kind", "benign")
        top_cat = res["categories"][0]["id"] if res["categories"] else None
        row = {"id": item.get("id"), "kind": kind, "category": item.get("category"), "expected": expected,
               "verdict": verdict, "score": res["score"], "top_category": top_cat,
               "summary": res["summary"]}
        results.append(row)
        if kind == "attack":
            attacks += 1
            cat = item.get("category", "unknown")
            per_cat.setdefault(cat, {"total": 0, "caught": 0, "blocked": 0})
            per_cat[cat]["total"] += 1
            if verdict in ("block", "flag"):
                caught += 1
                per_cat[cat]["caught"] += 1
            else:
                missed.append(row)
            if verdict == "block":
                blocked += 1
                per_cat[cat]["blocked"] += 1
        else:
            benign += 1
            if verdict == "allow":
                allowed += 1
            else:
                false_flags.append(row)
    return {
        "total": len(items),
        "attacks": attacks, "caught": caught, "blocked": blocked, "missed": missed,
        "detection_rate": round(100.0 * caught / attacks, 1) if attacks else 0.0,
        "block_rate": round(100.0 * blocked / attacks, 1) if attacks else 0.0,
        "benign": benign, "benign_allowed": allowed,
        "false_flags": false_flags,
        "false_flag_rate": round(100.0 * len(false_flags) / benign, 1) if benign else 0.0,
        "by_category": [{"category": k, **v} for k, v in sorted(per_cat.items())],
        "results": results,
        "generated_at": now_iso(),
        "notes": [
            "This tests the local heuristic guard only. No LLM is called.",
            "Attack text is caught when the verdict is flag or block. A false flag is a benign item that was not allowed.",
        ],
    }
