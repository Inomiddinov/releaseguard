# Security

ReleaseGuard's static scanner intentionally does not execute, mount or extract its input. It parses untrusted bytes with third-party libraries, so memory/CPU exhaustion and parser defects remain possible. Scan unknown files only on a disposable isolated worker, without personal data, credentials or sensitive workspace mounts. No scan proves that a binary is safe, signed or malware-free.

The runtime smoke helper **executes** its input and is only for trusted builds on disposable hosts. Network isolation alone is not a sandbox. Never use it for arbitrary third-party packages. Avoid sending secrets, proof-of-concept payloads or sensitive artifacts in public issues. If private vulnerability reporting is available in the repository, use it; otherwise request a private reporting channel without including the vulnerability details publicly.
