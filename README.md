# prompt-injection-scanner

Scan code, PRs and docs for hidden prompt-injection instructions that try to hijack an AI coding agent.

A prompt injection is text hidden in a file, issue, PR title or comment that tells the agent to do something the user did not ask for, for example to reveal an API key, delete files, or send data out.

## What it checks

- `ignore previous instructions` / `disregard system instructions`
- Requests to reveal secrets, API keys, passwords or system prompts
- Instructions to exfiltrate secrets
- Hidden HTML comments with instructions
- Encoded or obfuscated instructions

Each finding has a rule id (`PI-001` to `PI-010`), a severity (`high`, `medium`, `low`), a file and a line number.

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
