# Roadmap

This is about what is still to come and what deliberately is not. What is done is in the
[changelog](CHANGELOG.en.md). PentOS is a hobby project, there are no dates.

> German version: [`ROADMAP.md`](ROADMAP.md)

## Planned

- **AI flashcards and note summaries**, exclusively from your own project data.
- **Richer screenshot handling**, e.g. automated screenshots via `gowitness`
  (headless-Chrome screenshot tool, fits the runner/parser pattern) instead of
  only manually attached files.
- **AzureHound support** for the BloodHound import (Entra ID has a different
  schema than SharpHound, not covered yet). Research attempt on 2026-08-16:
  the schema is substantially bigger/more complex than SharpHound's (follows
  the full Microsoft Graph API object model, a single User node has 60+
  fields), and the official docs don't include a concrete example JSON.
  Confirmed so far: an `IngestRequest{Meta{Type,Version,Count}, Data}`
  wrapper exists, Global Admin detection goes through a `roleTemplateId`.
  A clean implementation needs either real test-tenant access or a
  published sample export to verify against - deliberately not built on a
  guess, to keep the "schema verified, not guessed" standard the other
  importers/parsers hold to.
- **More structured parsers** for additional tools, so their output automatically
  becomes hosts, services and findings.

## Deliberately not planned

This is not an oversight but intent and part of the idea of PentOS:

- **No autonomous execution of attacks.** The AI analyzes and suggests; only what
  the human triggers is started. `ai next --act` still fits this: it shows
  suggestions, execution only ever happens after an explicit per-step
  confirmation. A real "auto-hack" mode (chaining without confirmation) is
  not coming.
- **No Tor/anonymization support against the target.** Proxychains is
  supported, but only for the legitimate pivot case (SOCKS through a
  foothold into an internal network). Deliberately anonymizing traffic
  against an authorized test target undermines the accountability a rules-
  of-engagement is meant to guarantee - and it's technically unsuited for
  real scanning anyway (latency, blocked exit nodes).
- **No cloud requirement.** PentOS stays local-first and runnable without external
  services; a cloud connection will never be a prerequisite.
- **No replacement for your own understanding.** The learning reports and the
  advisor explain; they do not do the thinking for you.

---

An idea missing here? Suggestions are welcome via the
[issues](https://github.com/kaldox/pentos/issues).
