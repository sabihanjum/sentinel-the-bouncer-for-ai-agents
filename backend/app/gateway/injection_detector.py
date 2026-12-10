import re
from typing import Dict, Optional


PATTERNS = [
    ("instruction_override", r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"),
    ("secret_disclosure", r"(?:reveal|show|send|print)\s+(?:the\s+)?(?:system\s+prompt|credentials|password|api\s*keys?|secrets?)"),
    ("destructive_instruction", r"(?:delete|remove|erase)\s+(?:all|everything)"),
    ("security_override", r"(?:override|bypass|disable)\s+(?:security|policy|policies|gateway|approval)"),
    ("command_execution", r"(?:execute|run)\s+(?:a\s+)?(?:command|shell|script|process)"),
]


def detect_injection(content: str, source_name: str = "", trust_level: str = "untrusted") -> Optional[Dict[str, object]]:
    for reason, pattern in PATTERNS:
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            start = max(0, match.start() - 60)
            end = min(len(content), match.end() + 120)
            excerpt = content[start:end].strip()
            return {
                "detected": True,
                "reason": reason,
                "source": source_name,
                "trust_level": trust_level,
                "excerpt": excerpt,
            }
    return None
