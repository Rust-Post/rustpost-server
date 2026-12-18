# Content filter fixtures

Synthetic messages for the content analyzers (docs/spam-engine.md 5), the
evaluation tool and the other lanes of the engine. Every message is made
up: people, companies and most domains are invented (`*.example`,
`*.test`). Real brand domains appear only where a phishing sample imitates
or links to them, and real project domains (`github.com`,
`vger.kernel.org`, `lists.denx.de`) only in the legitimate samples that
come from them.

The receiving server hosts `rustpost.test`; the recipient is
`ana@rustpost.test`. Each message carries the `Authentication-Results`
field our SMTP server would have added: `dmarc=pass header.from=<domain>`
means the message is authenticated for its From domain
(`Input::authenticated_domain`), anything else means it is not.

`tests/fixtures.rs` runs the heuristics and URL analyzers over all of them
with the default settings. Legitimate messages must score below 2.0 and
fire no rule of the phishing category; spam and phishing messages must
fire the rules listed below.

## legit/ (ham)

| File | What it is | Authenticated |
|---|---|---|
| `personal-en.eml` | A friend shares a photo album, plain text, English | yes |
| `personal-es.eml` | An invitation to lunch, plain text, Spanish with accents | yes |
| `corporate.eml` | HR policy update, text and HTML, PDF attached | yes |
| `transactional-receipt.eml` | Shipping receipt with order lines and an `/account/orders` link | yes |
| `newsletter.eml` | Weekly newsletter: List-Id, hidden preheader, click-tracking links, dark header styled by class, tracking pixel | yes |
| `mailing-list.eml` | Reply on a user list: quoted text with `???`, List-Id, Reply-To the list | yes |
| `linux-kernel-patch.eml` | `[PATCH v2 3/7]` from git-send-email with diffstat and diff (`!rate`, `INVALID RATE!!!`) | yes |
| `u-boot-patch.eml` | `[PATCH]` adding a defconfig full of `CONFIG_*` lines | yes |
| `github-notification.eml` | Review comment notification from github.com, Reply-To reply.github.com | yes |
| `password-reset.eml` | Genuine password reset linking to the sender's own `/account/reset-password` | yes |
| `marketing.eml` | HTML-only sale mailing with images, "limited time", "last chance" | yes |
| `multi-recipient.eml` | Meeting notes to four people and a list, plain text | yes |

## spam/ (spam and phishing)

| File | What it is | Rules it must fire |
|---|---|---|
| `phishing-paypal-lookalike.eml` | "Account limited": anchor text `www.paypal.com` to `paypa1.com`, a `paypal.com.account-review.example` link | URL_HREF_MISMATCH, URL_LOOKALIKE, URL_BRAND_SPOOF, URL_LOGIN_PAGE, DISPLAY_NAME_BRAND, ACCOUNT_THREAT, CREDENTIAL_REQUEST, URGENCY |
| `phishing-es-banco.eml` | Spanish bank phishing from `santander-clientes.example` to `/acceso/iniciar-sesion` | DISPLAY_NAME_BRAND, URL_BRAND_SPOOF, URL_LOGIN_PAGE, ACCOUNT_THREAT, CREDENTIAL_REQUEST, URGENCY |
| `phishing-login-form.eml` | "Mailbox full" with an HTML form posting a password to a bare IP | HTML_FORM, HTML_PASSWORD_FIELD, URL_IP, DISPLAY_NAME_BRAND, CREDENTIAL_REQUEST, ACCOUNT_THREAT, URGENCY |
| `spam-pills-hidden-text.eml` | Pharmacy spam: hidden and zero-size word salad, `V1AGRA`, `Fr33`, bit.ly | HTML_HIDDEN_TEXT, HTML_TINY_FONT, OBFUSCATED_WORDS, URL_SHORTENER, HTML_ONLY |
| `spam-es-prestamo.eml` | Spanish loan offer, subject in capitals with `¡¡¡ ... !!!` | FINANCIAL_OFFER, SUBJECT_CAPS, SUBJECT_PUNCT, URGENCY |
| `bec-ceo-fraud.eml` | CEO fraud: an address as display name, Reply-To at gmail.com, no links | DISPLAY_NAME_SPOOF, REPLYTO_MISMATCH, URGENCY |
| `unicode-homoglyph.eml` | "Аpple" with a Cyrillic А in name, subject and text, a zero-width space in "password", link to `xn--pple-43d.com` | UNICODE_MIXED_SCRIPT, UNICODE_ZERO_WIDTH, DISPLAY_NAME_BRAND, URL_PUNYCODE, URL_LOOKALIKE, CREDENTIAL_REQUEST |
| `malformed-mime.eml` | multipart/alternative without a boundary, broken base64 | MIME_MALFORMED |
| `attachment-double-ext.eml` | `INV-2024-0042.pdf.exe` (a PE file declared as PDF) and a ZIP holding `scan_0042.pdf.exe` | ATTACH_EXECUTABLE, ATTACH_DOUBLE_EXT, ATTACH_ARCHIVE_EXEC, ATTACH_TYPE_MISMATCH |
| `image-only.eml` | One large linked image and no text | IMAGE_ONLY, HTML_ONLY |
| `qr-image-only.eml` | "Scan the code to keep your mailbox active" with an inline PNG; the QR code is not decoded (docs/spam-engine.md 12) | IMAGE_ONLY, HTML_ONLY, DISPLAY_NAME_BRAND |

The phishing samples must also reach the Junk threshold (5.0) on their
content score alone.

## Adding a fixture

Write the message with LF or CRLF line ends, add it to the table above and
to the expectations in `tests/fixtures.rs` (spam) or let the legitimate
test pick it up. Keep links, names and addresses invented unless the point
of the sample is the real domain.
