# prompt-injection-scanner

Scan code, PRs and docs for hidden prompt-injection instructions that try to hijack an AI coding agent.

A prompt injection is text hidden in a file, issue, PR title or comment that tells the agent to do something the user did not ask for, for example to reveal an API key, delete files, or send data out.

## What it checks

- `ignore previous instructions` / `disregard system instructions`
- Requests to reveal secrets, API keys, passwords or system prompts
- Instructions to exfiltrate secrets
- Hidden HTML comments with instructions
- Encoded or obfuscated instructions

Each finding has a rule id (`PI-001` to `PI-014`), a severity (`high`, `medium`, `low`), a file and a line number.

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

## Use

```bash
python scanner.py .
python scanner.py docs/
python scanner.py file.md --json
```

Exit code 0 means clean, 1 means findings were found.

## CI

`.github/workflows/scan.yml` runs the scanner on every pull request and fails the check when a high-severity finding is present.

## Example

`examples/malicious.txt` is flagged, `examples/clean.txt` is clean. Run:

```bash
python scanner.py examples/
```
