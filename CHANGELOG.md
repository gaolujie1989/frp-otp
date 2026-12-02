# Changelog

## v0.1.8 - 2026-12-02

- Support SHA-1, SHA-256, and SHA-512 TOTP validation via the server's `algorithm` setting. Existing configs default to SHA-512.
- Add `-algorithm` to the key generation command so the provisioning URI matches the configured algorithm.
- Default the authorization page to the server algorithm and autofill matching OTP codes, including codes imported through QR setup.

## v0.1.7 - 2026-12-02

- Add a light, dark, and follow-system appearance selector to the authorization page and PWA.
- Remember the selected appearance in the browser and apply it on the offline page.

## v0.1.6 - 2026-12-02

- Follow the system light or dark appearance on the authorization page and in the PWA.
- Apply appearance changes immediately to the OTP settings, scanner dialog, and offline page.

## v0.1.5 - 2026-12-02

- Add camera scanning and local QR image import to the authorization page and PWA.
- Fill in the TOTP key and algorithm for review before saving to the browser.
- Bundle the QR decoder for offline import.

## v0.1.4 - 2026-11-28

- Submit authorization using fetch so reloading or reopening the page does not replay the POST.
- Return JSON from `POST /knock` and redirect legacy `GET /knock` links to the authorization page.
- Prevent duplicate submissions while a request is pending.

## v0.1.3 - 2026-11-28

- Install the FRP authorization page as a standalone PWA and generate OTP codes offline.
- Save the OTP key and algorithm in browser local storage, and automatically fill the current SHA-512 code.
- Add a copy button for generated codes and keep clipboard reading, manual entry, and explicit authorization.

## v0.1.2 - 2026-11-01

- Enlarge OTP inputs and buttons with a responsive layout for mobile use.
- Add a clipboard button that accepts only six digits, preserves leading zeros, and reports invalid content or unavailable access.
- Keep the authorization form visible after submission and display success or failure above it.
- Add clipboard behavior and HTML response regression tests.

## v0.1.1 - 2026-10-26

- Make OTP grant duration configurable via `grant_duration`, defaulting to four hours.
- Add configurable `trust_networks` visitor CIDRs; default to 10.0.0.0/8 and 192.168.0.0/16, with an empty list disabling bypass.
- Validate access policy configuration and show the configured duration in the authorization UI.

## v0.1.0 - 2026-10-25

- Replace channel policies with a single five-minute global IP allowlist; deny visitors by default.
- Trust X-Forwarded-For only from private/loopback immediate peers and resolve proxy chains right to left.
- Fix OTP failure accounting, strict request/configuration parsing, cleanup, startup errors and graceful shutdown.
- Update Go to 1.27.3, frp to v0.71.1 and pquerna/otp to v1.5.0.
- Correct CLI, Makefile and non-root Docker packaging; add Compose and frps TOML examples.
