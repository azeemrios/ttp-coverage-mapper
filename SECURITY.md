# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities. Instead, use
GitHub's private reporting: **Security → Report a vulnerability** on this
repository (or email the maintainer). You'll get an acknowledgement within a few
days.

## Scope & threat model

TTP Coverage Mapper is a client‑side tool. Understanding what it does — and
doesn't — do with your data:

- **No backend.** The web app is static files. Detection rules you paste are
  processed in your browser; the only outbound call is to the Anthropic API
  (`api.anthropic.com`), and only when you have configured an API key.
- **API key handling.** Your key is stored in your browser's `localStorage`
  and sent only as the `x-api-key` header to the Anthropic API. It is never
  transmitted to, or logged by, anything operated by this project.
- **No third‑party assets.** All libraries are vendored in‑repo and served
  same‑origin; the app loads no external scripts, styles, or fonts.
- **Untrusted input.** Rule text and model output are rendered as text /
  HTML‑escaped, never executed.

Reports especially welcome: XSS via crafted rule files or model output,
API‑key leakage paths, and dependency issues in the vendored libraries.

## Sensitive data reminder for users

Detection rules can reveal what your organization can and cannot detect. If
that matters to you, self‑host the app (any static file server) and use the
CLI in `--no-llm` mode, which never sends data anywhere.
