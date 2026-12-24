# ai-prompt-pii-patterns

A small, zero-dependency catalog of regular expressions for spotting common personal data and secrets in text that is about to be sent to a language model, plus two helper functions that swap each match for a stable placeholder (`[EMAIL_1]`, `[SECRET_1]`, ...) and restore the originals afterwards.

Prompts, pasted logs, support tickets and config files often carry email addresses, phone numbers, API keys or private keys without anyone noticing. Regex cannot catch everything, but a transparent, auditable first pass is easy to add to a script or pipeline, and this repository keeps that pass small enough to read in one sitting.

## Features

- 15 patterns across three categories: `pii`, `secret` and `network`.
- Checksum validation where it helps: Luhn for payment card numbers, ISO 7064 mod-97 for IBANs.
- Deterministic, reversible placeholders: the same value always gets the same placeholder, so a model can still reason about "the same user" across a prompt.
- Overlap resolution (for example, a password inside a database URL is masked as a credential, not mistaken for an email address).
- Pattern definitions in plain JSON (`data/patterns.json`) so they can be reused from other languages.
- A synthetic benchmark set of realistic prompts with expected detection counts.
- No runtime dependencies, no network calls; everything runs locally in Node.js 18+.

## Quick start

```bash
# Obtain the repository, then:
cd ai-prompt-pii-patterns
npm test
```

```js
import { redactPrompt, restoreResponse } from "./src/index.mjs";

const prompt = "Reply to alice.example@example.com about the timeout from 203.0.113.42.";

const { redacted, map, counts } = redactPrompt(prompt);
console.log(redacted);
// Reply to [EMAIL_1] about the timeout from [IP_1].
console.log(counts);
// { email: 1, ipv4: 1 }

// Send "redacted" to your model, then put the originals back into its answer:
const modelAnswer = "I drafted a reply to [EMAIL_1] about [IP_1].";
console.log(restoreResponse(modelAnswer, map));
// I drafted a reply to alice.example@example.com about 203.0.113.42.
```

Keep `map` in your own process. It contains the original values, so do not log it or send it anywhere.

### Options

```js
redactPrompt(text, {
  only: ["email", "credit_card"],   // run just these pattern ids
  exclude: ["ipv4"],                // skip these pattern ids
  categories: ["pii", "secret"],    // restrict by category
  existingMap: previous.map,        // continue numbering across several prompts
});
```

`detectEntities(text, options)` returns matches with `start`/`end` offsets without modifying the text. `luhnCheck(value)` and `ibanCheck(value)` are exported for reuse.

### Using the patterns elsewhere

```js
import catalog from "./data/patterns.json" with { type: "json" };
const email = catalog.find((p) => p.id === "email");
const re = new RegExp(email.pattern, email.flags);
```

Patterns are written in JavaScript regex syntax. Most translate directly to PCRE or Python `re`; the ones using lookbehind (`(?<=...)`, `(?<!...)`) need an engine that supports it.

## Supported patterns

| id | Category | Placeholder | Validation | Notes |
| --- | --- | --- | --- | --- |
| `pem_private_key` | secret | `[PRIVATE_KEY_n]` | BEGIN/END markers | Multi-line; truncated blocks are missed |
| `jwt` | secret | `[JWT_n]` | `eyJ` header and payload | Encrypted JWTs (five segments) not covered |
| `github_token` | secret | `[GITHUB_TOKEN_n]` | Known prefixes | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` |
| `slack_token` | secret | `[SLACK_TOKEN_n]` | `xox*-` prefix | `xapp-` tokens not covered |
| `aws_access_key_id` | secret | `[AWS_KEY_n]` | Prefix + length | Key ID only, not the secret access key |
| `url_credentials` | secret | `[URL_PASSWORD_n]` | `scheme://user:pass@` | Masks the password only |
| `bearer_token` | secret | `[SECRET_n]` | Preceded by "Bearer" | 20+ character tokens |
| `generic_secret_assignment` | secret | `[SECRET_n]` | Label such as `api_key=`, `password:` | Skips `${VAR}`, `<placeholder>` and similar |
| `email` | pii | `[EMAIL_n]` | - | Role addresses are masked too |
| `iban` | pii | `[IBAN_n]` | Country length + mod-97 | Uppercase IBANs only |
| `credit_card` | pii | `[CARD_n]` | Luhn, 13-19 digits | Expiry and CVV not detected |
| `us_ssn` | pii | `[SSN_n]` | Separator + valid ranges | Undashed SSNs intentionally skipped |
| `us_phone` | pii | `[PHONE_n]` | NANP, needs a separator | +1 numbers only |
| `ipv4` | network | `[IP_n]` | Octets 0-255 | Four-part version strings can match |
| `mac_address` | network | `[MAC_n]` | Six hex octets | Colon or hyphen form |

Each entry in `data/patterns.json` carries its full false-positive notes.

## Synthetic benchmark dataset

`fixtures/synthetic-prompts.json` contains 12 prompts modelled on everyday LLM use: an incident debug log, a support ticket, an HR email draft, a `.env` snippet, a pasted deploy key, a finance memo, a SQL query, a network inventory, API client code, a CRM note, a prompt that already contains placeholder-looking text, and a clean technical question whose look-alike numbers should produce no detections.

Every value is fabricated: `example.com` / `example.org` addresses, 555-01xx phone numbers, RFC 5737 documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), published payment-network test card numbers and obviously fake key formats.

Each case lists `expected.counts` (detections per pattern id) and `expected.categories`. To benchmark your own redactor, run it on each `prompt` and compare. The test suite checks that this library matches every case and that `restoreResponse` reproduces the original text exactly.

## Limitations

- Regex finds well-formed identifiers. Names, street addresses, free-text health or financial details, and secrets without a recognisable prefix or label are not detected.
- False positives happen: version strings that look like IPv4 addresses, or long identifiers that pass Luhn by chance.
- False negatives happen too: unusual formatting, line breaks inside a value, or obfuscated text will slip through.
- Restoration only works if the model repeats placeholders exactly as given. Models sometimes rephrase or renumber them.
- Placeholders keep a category hint (for example `[EMAIL_1]`), which reveals the type of data even though the value is hidden.
- This is a helper, not a compliance guarantee. Review redacted output before sending sensitive material to any third party.

## Want automatic masking in your browser?

This library is for scripts and pipelines. If you would rather mask prompts while you type them into an AI chat in the browser, [MaskLoop](https://maskloop.vercel.app/) is a Chrome extension that detects and replaces sensitive text locally before it is sent.

Chrome Web Store: [Install MaskLoop from the Chrome Web Store](https://chromewebstore.google.com/detail/maskloop/pfibfkobmigfjphkckffpkkejdpkmloh)

## License

[MIT](LICENSE) (c) 2026 MaskLoop
