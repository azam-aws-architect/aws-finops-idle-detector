import re

PATTERNS = [
    (re.compile(r"\b\d{12}\b"), "<AWS_ACCOUNT_ID>"),
    (re.compile(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s\"']+"), "<AWS_ARN>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP_ADDR>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<EMAIL>"),
    (re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}"), "<AWS_KEY_ID>"),
]


def redact_text(text: str) -> str:
    out = text
    for pattern, replacement in PATTERNS:
        out = pattern.sub(replacement, out)
    return out
