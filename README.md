# Silicon Oath

**Evidence that travels with the device.**

Silicon Oath is an offline evidence layer for physical devices. An ordinary Android handset becomes the inspection station. On supported hardware it runs authorized, read-only checks and produces a signed record that a repairer, lender, or insurer can verify.

**[Visit Silicon Oath](https://danielkilonzi.github.io/silicon-oath/)** · [Read the founder essay](https://medium.com/@dnlkilonzi/the-machine-is-the-missing-witness-50430eec36c2) · [Discuss a pilot](https://www.linkedin.com/company/silicon-oath/services/request-proposal)

![Editorial illustration of a technician using one handset to inspect another](./bench.webp)

## Start with one handoff

The inspection workflow is deployed in three Kenyan repair shops. Financed and insured handsets are our first use case. The question we're testing with partners: can two teams act on the same inspection record without doing the work twice?

A pilot compares one returns, repair, or claims decision across **five authorized test handsets**. We measure time to decision, repeated checks, and agreement with the existing bench process. No live customer data or production integration is needed.

## How to read the evidence

The record separates three things: **what the device did**, **what the inspector inferred**, and **what couldn't be verified**. A trusted signature can show whether the record changed after signing. It doesn't make an old observation current or replace the receiving team's decision.

## About this repository

This repository contains the **public website only**, not the diagnostic engine or private product materials. The site is static: no analytics, form backend, or build dependencies. The pilot link opens LinkedIn.

- **Preview locally:** open `index.html` in a browser, or run `python3 -m http.server 8000` from the repository root.
- **Publishing:** GitHub Pages serves the root of `main`. Keep `.nojekyll` and use relative links for local assets so they resolve under the project URL.
- **Site files:** `index.html` contains the copy; `style.css` controls the layout; `bench.webp` is an editorial illustration, not a field photograph.
