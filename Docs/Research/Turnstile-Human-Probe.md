# Optional human-operated Turnstile staging probe

This is an opt-in fallback experiment for #26 when Cloudflare refuses an automated browser. It does not bypass a challenge: a person uses their ordinary browser on their own staging site. A real provider run has **not** yet been performed with this tool. Synthetic tests and an operator's later report are not independent production certification. Cloudflare documents that [production challenges are not supported in automated browsers](https://developers.cloudflare.com/cloudflare-challenges/reference/supported-browsers/); a generic challenge failure does not itself prove the cause.

## Privacy and prerequisites

Use a trusted, locally controlled machine, an isolated staging widget, the already deployed `tools/turnstile-stage` page and a normal browser. The operator must have Python 3 and a reviewed source snapshot. No keys or tokens belong in shell arguments, shell history, GitHub logs, issue comments, screenshots or chat. The local tool requires an interactive terminal and uses non-echoing prompts; it refuses a getpass fallback that would echo input. Nevertheless, a compromised terminal, browser, extensions, operating system, clipboard manager, screen recorder or Cloudflare can observe sensitive values. Python strings cannot be reliably wiped. Clipboard history and synchronization can retain a token; disable them according to local policy or do not use this method. Do not run commands while screensharing, and clear the clipboard according to local policy after each paste. Rotate the staging secret if exposure is suspected.

The widget site key is public by design; the widget **secret key must never be entered into the browser**. Keep the site key, secret, action, hostname and tokens out of chat regardless. The standalone browser page loads its existing `stage.js` and does not automatically issue a token.

## Local workflow (no GitHub Actions secrets or credentials transferred)

1. On the trusted machine, obtain and review the exact source snapshot containing `tools/turnstile_human_probe.py`, `tools/turnstile_staging.py`, `tools/turnstile_network_fault.py`, `tools/turnstile_staging_browser.py` and `demo/security.py`. Open a local interactive terminal in the source root and run `python3 tools/turnstile_human_probe.py --enable-human-staging`. The flag is not a credential. The tool refuses noninteractive or echoing terminals.
2. Enter the isolated widget's site key, matching secret key, staging hostname (no scheme/path) and action into the tool's **hidden** prompts. It validates configuration before requesting tokens. Do not paste its input or raw terminal contents into chat.
3. In a normal, non-automated browser open the already deployed staging fixture. Open the browser developer console. The following command issues one real challenge, then copies the resulting token to the clipboard without intentionally printing the token. **Replace only the two placeholder strings locally** with the public widget site key and configured action; never put the secret key here. The developer console can keep its command history. Some browsers may deny clipboard access; do not print the token as a workaround.

   ```javascript
   (async () => {
     const token = await window.archxStage.issue('YOUR_PUBLIC_SITE_KEY', 'YOUR_ACTION');
     await navigator.clipboard.writeText(token);
     console.log('Token copied to clipboard.');
   })().catch(() => console.log('Token could not be copied.'));
   ```

4. Paste the copied token into the terminal's **hidden** token prompt, then clear the clipboard. Repeat the same browser command for each of the four prompts, obtaining a new distinct token each time. Solve any legitimate Cloudflare challenge normally; do not bypass it. Tokens expire quickly and are single-use: issue all four promptly, do not use them elsewhere, and if the probe fails start again with four fresh tokens.
5. Only fixed scenario names and pass/fail are intentionally printed. Review the output before sharing it. The provider success, invalid-token, hostname/action mismatch and invalid-secret cases require actual expected Siteverify responses. The separately named timeout and upstream-failure cases are local loopback faults, **not** real Cloudflare outages. A failed run does not establish provider success or resolve #26. Ordinary OS, terminal, network and provider telemetry still exist; no logging approach here can guarantee complete privacy.

`tests/test_turnstile_human_probe.py` checks explicit opt-in, refusal of noninteractive/echoing terminals, suppression of synthetic secrets on errors, and fixed result labels. `tests/test_turnstile_staging.py` checks the scenarios with synthetic provider responses. Neither test contacts Cloudflare.

## Optional invalid-secret diagnostic

If the human probe's invalid-secret scenario fails, its fixed pass/fail output does not identify whether the adapter returned an unexpected result, the expected provider error was absent, or an HTTP/transport problem prevented the observation. The optional `tools/turnstile_invalid_secret_diagnostic.py` submits one fresh, human-issued token with a deliberately invalid synthetic secret directly to Siteverify. It asks for no real secret, does not test the adapter, and reports only allowlisted HTTP statuses and provider error codes; it cannot by itself make the original scenario pass. A fresh token is required; do not reuse tokens. Run only with operator consent on a trusted machine, using `python3 tools/turnstile_invalid_secret_diagnostic.py --enable-invalid-secret-diagnostic` (on Windows, `python` may be appropriate). Token transfer and provider telemetry carry the privacy limitations above. Review any output before sharing it. To check the actual adapter and observation logic against a new live token, use `python3 tools/turnstile_invalid_secret_diagnostic.py --enable-invalid-secret-check` instead. This uses the same deliberately invalid secret, requires no real secret, and prints only `provider_invalid_secret: pass` or `fail`. A passing diagnostic check is separate evidence from the full multi-scenario human probe. Synthetic tests exercise redaction and HTTP-error handling, not real provider behavior.
