# Security Policy

- **Zero Secrets in Repo:** Never commit API keys, bot tokens, `privkey*`, wallet JSON files, or session tokens. CI runs `tests/secret_scan.py` on every push and pull request.
- **Button-Only Approvals:** Enable `~/.poa-domains/require_button_confirm` (or `POA_REQUIRE_BUTTON_CONFIRM=1`) in production so `--dry-run` redacts raw `pdt1_...` confirmation tokens from stdout and locks `--no-stage`. Only an authorized Telegram inline button tap (`pda:confirm:*`) executes spends or signing mutations.
- **Local Key Custody:** Self-custody keys live solely in `~/.poa-domains/wallets/` (`0700`/`0600`) and are never transmitted over HTTP or MCP.
- **Reporting Vulnerabilities:** Open a private security advisory on GitHub instead of posting live keys or exploits in public issues.
