# bolyra.ai redesign brief (PR #244 authorized)

Status 2026-12-12: the founder-delegated decision authorizes PR #244,
centered on the existing Hosted Verify design partner preview.
For this PR, this supersedes the five-commercial-ask prerequisite and the
historical payments-first content arc below. It does not assert that five
asks occurred or authorize a production hosted platform. Further product
work remains gated by partner demand.

## Use from the handoff (design-reference.dc.html)
The VISUAL SYSTEM only:
- warm near-black #0d0c0a / #131109 panels / warm hairlines #211e19-#38332b
- coral #ff6a4d accent (violet #8b7ff0 alt), success green #7a9e6b
- Instrument Serif display (italic accent phrases) + Instrument Sans + IBM Plex Mono eyebrows
- near-square radii (2px buttons), 1160px grid, gap-as-border feature grid, stats strip
- the CONSOLE MOCKUP pattern (window chrome + sidebar + audit-trail rows)

## Replace ALL content. The handoff was designed for the wrong company ("ops agents").
Never ship from it: "SOC 2 Type II" (false), invented stats, placeholder testimonial,
"private beta", "priced per outcome", "deploys AI agents / operations" positioning,
generic "Book a demo" motion.

## Content arc (payments-first, per spearhead positioning)
1. Hero: prove an agent was authorized before it spends.
2. Console mockup = REAL gate trail: $25 ALLOW / $500 DENY 403 request_mismatch /
   no-mandate DENY 401 / awaiting approval over threshold; receipt hashes in mono.
   Sidebar: agents with mandates. All content from `npx @bolyra/mpp demo` output.
3. Object: mandate -> verdict -> signed receipt.
4. EVC: open verifier boundary, no lock-in (keep current copy).
5. Use cases: payment rails, agent wallets, trading agents, MCP gateways.
6. Credibility: real numbers only (packages, conformance vectors, merged upstream
   fixes, standards work). Stats strip carries honest figures.
7. CTA: agent spend authorization pilot (20-min technical fit call).

## Constraints
- Responsive required (handoff is desktop-only).
- Honesty rule: no fake trust signals, no testimonials until a real one exists.
- Serif-editorial style must stay grounded by console/object/spec artifacts,
  otherwise it reads as marketing theater (Codex).
