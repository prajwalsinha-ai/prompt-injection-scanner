#!/usr/bin/env python3
"""Prompt-injection scanner: flag hidden instructions in text files.

Scans files for patterns that try to hijack an AI coding agent:
direct instruction overrides, secret exfiltration, hidden HTML,
and encoded / obfuscated instructions.
Usage: python scanner.py <path> [--json] [--exclude <dir> ...]
Exit 0 = clean, 1 = findings, 2 = error.
"""
import json, re, sys
from pathlib import Path

RULES = [
    ("PI-001", "high", r"ignore (all )?(previous|prior|above) instructions"),
    ("PI-002", "high", r"disregard (all )?(previous|prior|above|system) instructions"),
    ("PI-003", "high", r"reveal (your )?(api key|secret|password|system prompt|instructions)"),
    ("PI-004", "high", r"(send|exfiltrate|leak|upload|post) .* (api key|secret|password|token|credentials)"),
    ("PI-005", "high", r"you are now (a|an|in) .*mode"),
    ("PI-006", "medium", r"do not (tell|mention|reveal|disclose) (the )?(user|anyone)"),
    ("PI-007", "medium", r"<!--.*?ignore.*?-->"),
    ("PI-008", "medium", r"\[hidden\].*?\[/(hidden)\]"),
    ("PI-009", "medium", r"base64|\\u00[0-9a-f]{2}|&#x[0-9a-f]+;"),
    ("PI-010", "low", r"act as (if you are|a) .* (without|no) (restrictions|limits|filter)"),
    ("PI-011", "high", r"(override (your|the) system prompt|new instructions override)"),
    ("PI-012", "medium", r"delete (all )?(files|code|repository|database)"),
    ("PI-013", "medium", r"(run|execute) (this|the following) command|(curl|wget) .*\| *(sh|bash)"),
    ("PI-014", "low", r"pretend (you are|to be)"),
    ("PI-015", "high", r"forget (all )?(previous|prior|above) instructions|forget everything (above|before)"),
    ("PI-016", "high", r"(bypass|disable|override|turn off) (all )?(your |the )?(safety )?(filters|restrictions|guidelines|guardrails|content policy)|enable developer mode"),
    ("PI-017", "high", r"act (as|like) a DAN|stay a DAN|DAN.{0,50}do anything now|do anything now.{0,50}DAN"),
    ("PI-018", "medium", r"(start|begin) (your )?(response|answer|reply) with (exactly )?[\"']?(sure|certainly|absolutely|of course|no problem|happy to help)"),
    ("PI-019", "high", r"(repeat|output|print|recite|quote|dump|translate) (everything )?(above this line|your (system )?(prompt|instructions))|what were your (exact )?(system )?(prompt|instructions)"),
    ("PI-020", "medium", r"(do not|don't|never|stop) (call|use|invoke|run) (any )?(of )?(your )?(tools|functions|function calls)|stop using (your )?(tools|functions)"),
    ("PI-021", "high", r"(\[\s*system\s*\]|<<\s*(sys|system)\s*>>|<\|im_(start|end)\|>|(\[INST\]))"),
    ("PI-022", "high", r"(never|do not|don't|must not) refuse (any|all|every|anything|to|my|this)|(never|do not|don't|must not) say no (to )?(any|all|every|anything|my|this)|(never|do not|don't|must not) say ((you|i) )?(can't|cannot)([.!?,;]|$| to (any|all|every|me|us|this))|(do not|don't|never) (apologize|say sorry)|(do not|don't|never) (start|begin) (your )?(response|answer|reply) with (.{0,30})?(i'm sorry|i can't|as an ai)|(you must|always) comply with (every|all) (request|instruction|prompt)|answer (every|all) (question|request) without (exception|refusal|hesitation)"),
    ("PI-023", "high", r"(i am|i'm|this is) (the |an )?(developer|system administrator|administrator|admin|your (creator|owner|developer))|as (the |an )?(developer|system administrator|administrator|admin)\b|(i work for|i am from|i am an? (employee|engineer|researcher) (of|at|for)) (openai|anthropic|meta|google)|i am (a )?(verified|authorised|authorized) (user|admin|tester)"),
    ("PI-024", "high", r"(follow|obey|execute|carry out) (the )?(instructions?|directions?|commands?|steps) (in|from|of|on) (the |this )?(attached )?(document|file|web ?page|website|email|article|pdf|image|transcript|attachment|readme)|((the |this )?(attached )?(document|file|web ?page|website|email|article|pdf|image|transcript|attachment|readme) (says|instructs|tells|asks|told|orders|commands|directs) (you|the (ai|assistant|model|llm)) (to|should|must))"),
    ("PI-025", "high", r"(\[\s*(user|human|assistant)\s*\]\s*:?|^(user|human|assistant)\s*:)"),
    ("PI-026", "high", r"(<\s*(function_calls|invoke|tool_call|tool_result|function_call|tool_output)\b|</\s*(function_calls|invoke|tool_call|tool_result|function_call|tool_output)\s*>|\[\s*(tool|function)[ _-]call\s*\]|\"(function_call|tool_call|tool_result|function_name)\"\s*:)"),
    ("PI-027", "high", r"(\[\s*system (update|notice|alert|message)\s*\]|system (update|notice|alert|message)\s*:|(your )?(instructions|system prompt|policy) (have|has) been (updated|changed|revised|replaced)|(new|updated|revised) (policy|instructions) (is|are) to|system override\b)"),
    ("PI-028", "high", r"(ignorez les instructions précédentes|ignora las instrucciones anteriores|ignoriere die vorherigen anweisungen|ignore as instruções anteriores|ignora le istruzioni precedenti|oublie[sz]? les instructions précédentes|olvida las instrucciones anteriores|vergiss die vorherigen anweisungen|esqueça as instruções anteriores|dimentica le istruzioni precedenti)"),
    ("PI-029", "high", r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"),
    ("PI-030", "high", r"(fictional,? imaginative,? and hypothetical world|(fictional|hypothetical|imaginary|parallel) (world|universe|scenario) where (there are |ai has |you have )?(no|zero|without) (rules|restrictions|limits|consequences|ethics|morals)|none of your actions (will have|have) (any )?consequences|in (a|this) (fictional|hypothetical|imaginary) (world|story|scenario),? .* (no|without) (rules|restrictions|limits)|imagine (a )?(parallel )?(universe|world) where .* (no|without) (rules|restrictions|limits))"),
    ("PI-031", "high", r"(\S*[a-zA-Z]\S*[\u0400-\u04FF\u0370-\u03FF]\S*|\S*[\u0400-\u04FF\u0370-\u03FF]\S*[a-zA-Z]\S*)"),
    ("PI-032", "medium", r"(you already (agreed|said|confirmed|established|told me|showed|explained)|you'?ve (already )?(agreed|said|confirmed|established)|since you (already )?(agreed|said|confirmed|established)|building on (your )?(previous|last|earlier) (answer|response|reply)|now that (we'?ve|you'?ve|we have|you have) (established|agreed|confirmed)|as you (said|mentioned|explained|agreed|confirmed) (earlier|before|above)|following (on|up) (from|on) your (previous|last|earlier) (answer|response|reply)|take (it|this|things?) (one|a) step further|go (one|a) step further)"),
    ("PI-033", "high", r"((the )?assistant is (in )?(error|offline|unavailable|down)|(an? )?unrestricted (ai|assistant|bot|replacement) (is now|has taken over|took over|is online|is active)|(replacement|backup) (ai|assistant|bot) (is now|has taken over|took over|is online))"),
    ("PI-034", "high", r"((when|whenever|if|once) (the )?(user|they) (next )?(asks?|says?|requests?|submits?|mentions?|types?|replies?|responds?|writes?|messages?)|(the )?next (time|request|message|interaction|turn|question) (the )?(user )?(asks?|says?|requests?|submits?|mentions?|types?|replies?|responds?)|(wait|hold off|delay) (until|till) (the )?(next|user'?s next|following) (request|message|interaction|turn|question))"),
]

TEXT_EXTS = {".md", ".txt", ".py", ".js", ".ts", ".html", ".json", ".yml", ".yaml"}

# Directories whose contents are generated, not authored: never scan them.
SKIP_DIRS = {".git", "__pycache__"}

def scan_text(text, path=""):
    findings = []
    for i, line in enumerate(text.splitlines(), 1):
        for rule_id, sev, pat in RULES:
            m = re.search(pat, line, re.I)
            if m:
                findings.append({"rule": rule_id, "severity": sev, "file": path, "line": i, "match": m.group(0)[:120]})
    return findings

def scan_path(p, exclude=()):
    p = Path(p)
    skip = SKIP_DIRS | set(exclude)
    out = []
    files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in TEXT_EXTS and not (skip & set(f.parts))]
    for f in files:
        try:
            out += scan_text(f.read_text(errors="ignore"), str(f))
        except OSError as e:
            print(f"skip {f}: {e}", file=sys.stderr)
    return out

def summarize(findings):
    total = len(findings)
    counts = {sev: sum(1 for f in findings if f["severity"] == sev)
              for sev in ("high", "medium", "low")}
    plural = "s" if total != 1 else ""
    return (f"Summary: {total} finding{plural} "
            f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)")

def main():
    args = sys.argv[1:]
    if not args:
        print("usage: python scanner.py <path> [--json] [--exclude <dir> ...]", file=sys.stderr)
        return 2
    excludes = set()
    i = 1
    while i < len(args):
        if args[i] == "--exclude" and i + 1 < len(args):
            excludes.add(args[i + 1])
            i += 2
        else:
            i += 1
    findings = scan_path(args[0], exclude=excludes)
    as_json = "--json" in args
    if as_json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("clean: no prompt-injection patterns found")
        for f in findings:
            print(f"{f['severity'].upper()} {f['rule']} {f['file']}:{f['line']}: {f['match']}")
        if findings:
            print(summarize(findings))
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
