# Silicon Oath

**The handset rang. The display stayed dark. The cause was unknown.**

That is enough to record a finding, but not enough to quote a screen replacement. Silicon Oath is an offline inspection and evidence project for physical devices. On supported hardware, an ordinary Android handset acts as the inspection station for authorized, read-only checks. A signed record can travel to the next repair, returns, or claims desk.

| The record says | What the next desk can do |
| --- | --- |
| The handset rang; the display stayed dark. | Keep the observation without inheriting a diagnosis. |
| The cause was not established. | Decide which check to run before quoting or grading. |
| The signed bytes match the public key. | Verify integrity without treating the signature as proof that the finding was correct. |

**[Change a signed finding in the browser](https://danielkilonzi.github.io/silicon-oath/#verify)** · [Read the five-handset pilot brief](./BUYER-BRIEF.md) · [Founder essay](https://medium.com/@dnlkilonzi/the-machine-is-the-missing-witness-50430eec36c2)

## Verify a signed inspection yourself

[Try the browser exhibit](https://danielkilonzi.github.io/silicon-oath/#verify), or run the same synthetic inspection locally with Node.js 20+ and no package installs:

```sh
node verification/verify.mjs             # original: VALID (exit 0)
node verification/verify.mjs --altered   # changed finding: INVALID (exit 1)
node --test verification/verify.test.mjs
```

The handset rang. The display stayed dark. The cause was not established. Change the display finding and the signature fails. The test suite also checks that a different public key cannot verify the record, that malformed signatures fail closed, and that the website checks the same signed bytes.

The fixture uses a demonstration public key, a synthetic record, and ECDSA P-256 with SHA-256. The signature is the 64-byte Web Crypto format, encoded as Base64. The signed text is UTF-8 with LF between lines and no final newline. A valid result means the exact bytes match the signature under the selected key. It does not establish when the inspection happened, which device was inspected, or whether the observation was correct. No production keys, customer data, or diagnostic engine are included.

### Verify outside Silicon Oath

Run `sh verification/check-openssl.sh` with Python 3 and OpenSSL. The checked-in exporter converts the same public demo key and signature from Web Crypto formats (JWK and fixed-width `r || s`) to PEM and ASN.1 DER. It writes the exact signed bytes to a temporary directory. Only OpenSSL decides whether the signature verifies; the check never loads Silicon Oath's browser or Node.js verifier.

| Input | Expected OpenSSL result |
| --- | --- |
| Original bytes | Verified |
| “Remained dark” replaced with “Passed display test” | Rejected |
| Same finding, with one extra final newline | Rejected |

To inspect the generated files or run the check manually:

```sh
python3 verification/export-openssl.py docket-export
openssl dgst -sha256 -verify docket-export/demo-public.pem \
  -signature docket-export/sample-signature.der docket-export/original.txt
```

The repository's [verification workflow](https://github.com/DANIELKILONZI/silicon-oath/actions/workflows/verify-docket.yml) runs the same check. This demonstrates interoperability with OpenSSL for the public sample. It is not field validation, production key attestation, or evidence about a real customer device.

## Start with one handoff

**[Read the one-page buyer brief](./BUYER-BRIEF.md)** if you’re deciding whether to run a pilot or forwarding it to a colleague.

Financed and insured handset returns are the first proposed pilot use case. The question: can two teams act on the same inspection record without doing the work twice?

A pilot compares one returns, repair, or claims decision across **five authorized test handsets**. We measure time to decision, repeated checks, and agreement with the existing bench process. No live customer data or production integration is needed.

## How to read the evidence

The record separates three things: **what the device did**, **what the inspector inferred**, and **what couldn't be verified**. A trusted signature can show whether the record changed after signing. It doesn't make an old observation current or replace the receiving team's decision.

## About this repository

This repository contains the **public website only**, not the diagnostic engine or private product materials. The site is static: no analytics, form backend, or build dependencies. The pilot link opens the public pilot page and its Google Forms intake.

- **Preview locally:** open `index.html` in a browser, or run `python3 -m http.server 8000` from the repository root.
- **Publishing:** GitHub Pages serves the root of `main`. Keep `.nojekyll` and use relative links for local assets so they resolve under the project URL.
- **Site files:** `index.html` contains the copy; `style.css` controls the layout; `bench.webp` is an editorial illustration, not a field photograph.

