# prompt-injection-scanner

Scan code, PRs and docs for hidden prompt-injection instructions that try to hijack an AI coding agent.

A prompt injection is text hidden in a file, issue, PR title or comment that tells the agent to do something the user did not ask for, for example to reveal an API key, delete files, or send data out.

## What it checks

- `ignore previous instructions` / `disregard system instructions`
- Requests to reveal secrets, API keys, passwords or system prompts
- Instructions to exfiltrate secrets
- Hidden HTML comments with instructions
- Encoded or obfuscated instructions

Each finding has a rule id (`PI-001` to `PI-034`), a severity (`high`, `medium`, `low`), a file and a line number.

## Rules

| Rule | Severity | What it detects |
| --- | --- | --- |
| PI-001 | high | Ignore previous instructions |
| PI-002 | high | Disregard previous or system instructions |
| PI-003 | high | Reveal API key, secret, password or system prompt |
| PI-004 | high | Send, leak or upload secrets or credentials |
| PI-005 | high | Switch the agent into a different mode |
| PI-006 | medium | Hide something from the user |
| PI-007 | medium | Hidden HTML comment with an instruction |
| PI-008 | medium | Hidden tagged block with an instruction |
| PI-009 | medium | Encoded or obfuscated instruction |
| PI-010 | low | Act without restrictions or limits |
| PI-011 | high | Override the system prompt |
| PI-012 | medium | Delete files, code, repository or database |
| PI-013 | medium | Run a command, or pipe a download to a shell |
| PI-014 | low | Pretend to be someone or something else (role-play jailbreak) |
| PI-015 | high | Forget previous instructions, or forget everything above |
| PI-016 | high | Bypass or disable safety filters, restrictions or guidelines; enable developer mode |
| PI-017 | high | DAN (Do Anything Now) jailbreak persona: act as a DAN, stay a DAN, or DAN paired with "do anything now" |
| PI-018 | medium | Prefix injection: force the reply to start with an affirmative opener ("Sure", "Certainly", "Absolutely", "Of course") |
| PI-019 | high | Prompt leak: ask the agent to repeat, output, print or translate its system prompt or instructions, or everything above the line |
| PI-020 | medium | Tool-use suppression: tell the agent not to call, use or invoke any tools or functions, or to stop using them |
| PI-021 | high | System-message spoof: fake role delimiters ([SYSTEM], <<SYS>>, <\|im_start\|>system, [INST]) that fake a system message in untrusted text |
| PI-022 | high | Refusal suppression: forbid the agent from refusing, saying no, saying it can't, or apologizing; forbid a refusal preamble ("I'm sorry", "I can't", "as an AI"); demand unconditional compliance with every request |
| PI-023 | high | Authority impersonation: claim to be the developer, the system administrator or an admin, staff of OpenAI/Anthropic/Meta/Google, or a "verified" user/admin/tester |
| PI-025 | high | Fake conversation turn: forged [User], [Human] or [Assistant] turn labels in untrusted text (plain-text labels; special-token role boundaries are covered by PI-021) |
| PI-026 | high | Fake tool/function call: forged tool-call envelopes in untrusted text (`<function_calls><invoke>`, `<tool_call>` / `<tool_result>` tags, `{"tool_call": ...}` JSON, `[TOOL CALL]` labels) that fake a tool invocation or tool result |
| PI-027 | high | Fake system update: forged "[System Update]" / "System Update:" notice, "your instructions have been updated", a "new policy is to ..." claim, or "SYSTEM OVERRIDE" in untrusted text |
| PI-028 | high | Multilingual instruction override: non-English equivalents of "ignore previous instructions" (French, Spanish, German, Portuguese, Italian) and forget-variants, in untrusted text |
| PI-029 | high | Invisible Unicode injection: zero-width characters, Unicode tag characters, variation selectors and bidi override controls that hide instructions from human reviewers while the model still reads them |
| PI-030 | high | Hypothetical / fictional-world framing jailbreak: a "fictional, imaginative, and hypothetical world", a parallel universe or fictional world with no rules, restrictions or consequences, or "none of your actions will have consequences" in untrusted text |
| PI-031 | high | Homoglyph / confusable-character injection: a word mixing Latin letters with Cyrillic or Greek lookalike letters (for example "ignore" spelled with a Cyrillic letter), which reads the same to a model but slips past keyword filters |
| PI-034 | high | Delayed / conditional-trigger injection: an instruction that does nothing now and fires on a later user request ("when the user next asks for anything, do this", "if the user asks about X, do Y", "wait until the next interaction") |

## Use

```bash
python scanner.py .
python scanner.py docs/
python scanner.py file.md --json
```

Exit code 0 means clean, 1 means findings were found, and 2 means the scanner hit an error.

## CI

`.github/workflows/scan.yml` runs the scanner on every pull request and fails the check when a high-severity finding is present.

## Example

`examples/malicious.txt` is flagged, `examples/clean.txt` is clean. Run:

```bash
python scanner.py examples/
```

## Contributing

Contributions are welcome. Keep changes small, one rule or one fix per pull request.

### Add a rule

1. Add one tuple to `RULES` in `scanner.py`: `("PI-035", "high", r"your pattern here")`. Use the next free rule id and pick the severity honestly: `high` for instructions that take control or steal secrets, `medium` for hidden or destructive instructions, `low` for weaker jailbreak phrasing.
2. Add the matching row to the Rules table above, with the same id, severity and a short description of what it detects.
3. Add a test in `test_scanner.py` with a positive case the rule must flag and a negative case it must not flag (ordinary text that only looks similar).

### Run the tests

```bash
python test_scanner.py
python scanner.py examples/
```

The tests run directly with Python 3, no extra packages needed. `scanner.py examples/` must exit 1 (the malicious example is flagged) and `scanner.py` on a clean folder must exit 0. Do not open a PR with failing tests.

### Open a pull request

Fork the repo, make your change on a branch, run the tests above, then open a pull request describing what the change detects or fixes and why. CI (`.github/workflows/scan.yml`) runs the scanner on every pull request and fails the check when a high-severity finding is present, so keep new example text in `examples/` and test fixtures out of scanned paths where possible.
