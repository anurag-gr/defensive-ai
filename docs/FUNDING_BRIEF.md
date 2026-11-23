# Funding brief: pre-seed paths

Checked live on **2026-11-23 (America/New_York)**. Each section is meant to fit on one page.

---

## 1. Y Combinator W27: "AI for the Air-Gapped Economy" RFS

| | |
|---|---|
| **What** | YC's Winter 2027 Requests for Startups include *AI for the Air-Gapped Economy* (author: Brad Flora). It asks for "on-prem models, deployment tooling, security accreditation, and hardware" for defense contractors, banks, hospitals and nuclear plants. https://www.ycombinator.com/rfs |
| **Deadline** | The on-time W27 deadline **already passed: Nov 2, 2026, 8pm PT.** YC "is still accepting late applications" but makes no promise about response time. On-time applicants hear back by **Dec 11, 2026**. https://www.ycombinator.com/apply/ |
| **Batch** | January–March 2027, in person in San Francisco. https://www.ycombinator.com/apply/ |
| **Next options** | Apply late to W27 now, or apply early to a future batch (Spring/Summer/Fall) through Early Decision: https://www.ycombinator.com/early-decision |
| **Terms** | $500,000 on two SAFEs: $125k for 7%, plus $375k on an uncapped MFN SAFE. https://www.ycombinator.com/deal |
| **Eligibility** | Open to any startup and any idea. The RFS is optional ("you don't need to work on these ideas to apply"). |
| **Fit: strong** | An under-$1k appliance that runs entirely inside the customer's walls, never calls the internet (enforced by `defensive-ai status`), and ships signed offline updates. That matches the RFS's "hardware + deployment tooling" ask word for word. **Gap:** YC will ask about accreditation (e.g., which buyer and which certification path). Name one design partner before applying. |
| **Cost** | Free to apply. |

---

## 2. Outerlimit

| | |
|---|---|
| **What it actually is** | **Not a fund, fellowship, or accelerator.** Outerlimit is an agentic-AI security startup (London/New York, founded 2025) that came out of stealth on 2026-09-22 with a **$16M pre-seed** led by AlbionVC, with Evolution Equity Partners and Crane Venture Partners. https://www.outerlimit.com/company-news/outerlimit-launch, https://www.outerlimit.com/company/about-us |
| **Deadline / application** | **None exists.** No program, cohort or application was found on outerlimit.com. Its public "programs" are a channel **Partner Program** for resellers/SIs/tech vendors (https://www.outerlimit.com/) and hiring (https://www.outerlimit.com/company/careers). |
| **Realistic paths** | (a) A **technology/channel partnership** where defensive-ai telemetry feeds agent-action authorization. (b) **The investors behind it** as a pre-seed route: AlbionVC (https://albion.vc/spotlight/news/outerlimit-raises-16m-in-pre-seed/), and Twin Track Ventures, whose partner Nicola Sinclair is named as an Outerlimit angel investor in the launch post. Third-party profiles describe it as a pre-seed/seed dual-use deep-tech fund (https://twintrack.vc). |
| **Fit: medium as a partner, unproven as a funder** | Outerlimit secures *cloud/enterprise AI agents*, and defensive-ai secures *air-gapped networks with one local agent*. The two complement each other rather than compete. **Decision needed:** confirm whether "Outerlimit" meant this company or a different program. |
| **Cost** | Free. |

---

## 3. OpenAI startup credits ("OpenAI for Startups")

| | |
|---|---|
| **What** | API credits, rate-limit upgrades and solutions-engineering time for startups. https://openai.com/business/why-openai/startups/ |
| **Eligibility** | **You must be backed by a VC in OpenAI's partner network.** Named examples: Thrive Capital, Sequoia, a16z, Kleiner Perkins, Conviction Partners (the list is not complete). The application needs a **referral code from your VC**, a product/API-use description, the company name, a business email and basic funding details. No pitch deck is required. |
| **Deadline / amount** | **No public deadline or credit amount is posted.** Amounts come through your VC. Once credits run out you are billed automatically, which is a **paid** service. |
| **Fit: low for now, conditional later** | The product never calls a cloud API at runtime (air-gapped by design). Credits could only help **at provisioning time** (offline-side engineering), e.g. generating synthetic attack-log test fixtures or drafting plain-language playbook text. **No customer data could ever go to the API.** It is only reachable after a partner-VC round. |
| **Zero-spend alternative** | Use open-weight models locally for the same jobs (Qwen2.5 via hailo-ollama on the Pi, llama.cpp on x86). They cost nothing and keep the "never touches the cloud" story clean. |

---

## Recommendation
1. **YC:** submit a late W27 application now (free), or prepare for the next batch through Early Decision. Lead with the RFS match and the working CLI demo (`defensive-ai simulate`).
2. **Outerlimit:** treat it as a partner or investor-intro path, not a funding program.
3. **OpenAI credits:** park until a partner-VC check lands. The runtime does not need them.
