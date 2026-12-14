# Debrief: who would switch, and who would pay?

**December 11, 2026 · Market research, not a product specification.** Companion to the [technical and product review](pre-vs-02-validation.md). Prices are public offers in USD observed on this date unless labeled as experiments. No prospective customer has been contacted, charged or counted as a Debrief adopter in this research.

## Decision

**Neither product has earned a paid launch.** A developer can transfer a conversation for free. A builder can embed a local store for free. The most damaging competitive evidence is that several alternatives already do the *specific* jobs that might otherwise sound distinctive: cross-host startup context, citation checks, scoped storage and correction.

| | Original coding idea | Pre-VS-02 standalone SDK idea |
| --- | --- | --- |
| Strongest evidence for it | Developers report missing recent work and overwriting another worktree’s task. There are identifiable incidents to reproduce. | Teams integrate memory into real products and replace providers when retrieval fails. Vendors list prices for managed operation and support. |
| Evidence against it | Hosts and extensions already transfer context. Two-tool users barely differ from single-tool users on one relevant survey measure. | The buyer of managed retrieval is paying someone else to run it. An embedded Kernel returns much of that work to the buyer. |
| First user | A developer who repeatedly moves unfinished, uncommitted work between agents in parallel checkouts. | A maintainer shipping a desktop or on-premises agent who already owns a local store and a painful upgrade, isolation or deletion problem. |
| First budget owner to test | Engineering lead responsible for rework across a team using multiple approved hosts. | Product engineering lead responsible for shipping and supporting installations on customer machines. |
| Decision today | **Test first, moderate confidence.** Sell fewer repeated or wrong actions, not more retained context. | **Do not launch horizontally, high confidence.** Test one integration and upgrade offer alongside the coding trial. |
| Missing proof | Advantage over the best installed alternative, voluntary reuse, paid continuation. | Independent adoption without compensating storage, maintenance savings, paid support renewal. |

**The strongest case for starting with the SDK:** one integration could distribute Debrief to many end users without asking each developer to install hooks. Reverse the order if two independent non-coding teams replace existing storage with the same small interface and one funds production support while the coding trial cannot beat a file. A single commissioned adapter is consulting, not a platform.

## What the survey actually measures

I analyzed the public respondent rows from the [2026 Stack Overflow Developer Survey](https://github.com/StackExchange/Survey/tree/9dd5c163b7ec09ce5503f711c37a99dbd80ff3c7/packages/archive/2026), rather than multiplying headline percentages. [Methodology](https://survey.stackoverflow.co/2026/methodology/): 30,903 valid responses from 169 countries, June 23–August 5. Participation was voluntary, questions have different eligible populations, and missing answers are not negative answers. These exploratory groups are neither population estimates nor sales leads. They can overlap.

### Coding: recruit by incidents, not tool count

Of 8,403 respondents reporting daily coding-assistant or coding-agent use at work, 5,695 named at least one coding product used in the past year **and** answered both work-context questions. The remaining 2,708 are excluded, not counted as pain-free. A narrow proxy combines reporting wrong AI context with copying information between tools. Copying can involve non-AI tools. Neither answer attributes the problem to a switch, and a year of product use is not concurrent use.

| Daily coding users with those answers | Respondents | AI uses wrong context | Copy between tools | Both in same response |
| --- | ---: | ---: | ---: | ---: |
| Exactly one coding product | 989 | 168 (17.0%) | 301 (30.4%) | 64 (6.5%) |
| Exactly two | 1,430 | 239 (16.7%) | 518 (36.2%) | 100 (7.0%) |
| Two or more | 4,706 | 970 (20.6%) | 1,869 (39.7%) | 460 (9.8%) |
| Two to four | 3,505 | 671 (19.1%) | 1,322 (37.7%) | 294 (8.4%) |
| Both Claude Code and Codex, any other products | 1,776 | 379 (21.3%) | 746 (42.0%) | 186 (10.5%) |
| Same pair, at most four products total | 939 | 167 (17.8%) | 352 (37.5%) | 67 (7.1%) |

**Do not add the rows.** Restricting the named pair to at most four products reduces the apparent difference from single-product users from 4.0 to 0.6 percentage points. People who check many options, their workloads or their exposure to AI may explain part of the broader difference. The survey does not establish causation. Do not buy ads targeting everyone using two agents.

Among the **460** in the two-or-more group reporting both signals:

- **393 (85.4%)** also start new chats to reset context. A reset can be intentional. Offer a preview and a clean start, not compulsory reinjection.
- **262** prefer individual control and **43** want no AI retention. User control does not imply willingness to run local storage or buy a privacy product.
- **99/459** answering the purchasing question report final tool selection or budget authority. Of those answering the separate spending-actions question, **36/94** report increased AI spend based on results and **43/94** report limits. Actions may coexist; neither is a memory purchase.

Across the [AI survey](https://survey.stackoverflow.co/2026/ai/data), 6,877/12,825 prefer personal control. In a different question, 3,305/13,144 cite output quality as the primary reason for switching versus 283 citing security, privacy or compliance. These denominators include non-switchers. [Adoption factors](https://survey.stackoverflow.co/2026/knowledge/data) still put security/privacy among the top three choices of 3,290/11,462 respondents. **Lead with the prevented mistake; make local control a condition of adoption.**

### SDK: a category exists, but the proposed package is untested

The [memory-tool question](https://github.com/StackExchange/Survey/blob/9dd5c163b7ec09ce5503f711c37a99dbd80ff3c7/questions/ai/AIMem.yaml) names nine products. The published denominator **1,392** includes people selecting past use **or** future interest; only **599** select past use. Mem0’s 279/1,392 is not global market share. No selection is not evidence of no memory stack: custom SQLite, other products and skipped answers are possible.

**480** respondents name both a memory product and an orchestration tool or framework used in the past year. That is a proxy for familiarity, not proof of building an agent, using the two together or buying anything. **52/599** selected all nine memory products; some weekly tool counts are implausible. To check sensitivity, repeat with only one to three selections in each product category.

| Among past-year users in both categories | Any number selected | One to three in each |
| --- | ---: | ---: |
| Respondents | 480 | 219 |
| Final decision or budget role / answered role | 175/383 | 65/170 |
| Answered programming languages | 341 | 146 |
| Python / answered languages | 236/341 (69.2%) | 100/146 (68.5%) |
| TypeScript / answered languages | 175/341 (51.3%) | 66/146 (45.2%) |
| Rust / answered languages | 90/341 (26.4%) | 31/146 (21.2%) |
| TypeScript or Rust / answered languages | 196/341 (57.5%) | 77/146 (52.7%) |
| Python but neither TypeScript nor Rust | 73/341 (21.4%) | 41/146 (28.1%) |

Languages overlap and describe general development, not preferred bindings. **Do not infer “build Python too.”** Ask maintainers to bring a live integration. If they want Python, test an existing host adapter before freezing TypeScript. If they prohibit spawning a child process, `mem rpc` does not solve their deployment problem even if they use TypeScript. The survey contains no endorsement of `State Slot`, `Link`, `Bi-Temporal Validity`, `RecallReranker` and `EventHook` as one purchase.

## What customers can already do

### Coding alternatives and buying triggers

| Substitute and primary evidence | Commercial implication |
| --- | --- |
| [Two-tool handoff skill](https://github.com/jensvanbellen/agent-handoff) writes a file; [Showagent](https://github.com/aytzey/showagent) converts local sessions. Both are MIT-licensed. [VS Code](https://code.visualstudio.com/docs/agents/run/agent-harnesses) supports selected handoff directions. [Zuse](https://www.zuse.sh/blog/switch-coding-agents-mid-task) carries prior context in the same checkout; [local beta is free](https://www.zuse.sh/pricing), cloud is $20/month after introductory pricing. | Copying chat is already a feature. Compare against a short handoff and an actual converter or host, not an empty prompt. Cloud machine time is not the price of handoff. |
| [Claude-Mem #4245](https://github.com/thedotmack/claude-mem/issues/4245): Codex surfaced weeks-old observations instead of the just-ended Claude work. The maintainer reports an opt-in fix shipped in 13.29.0. [Pricing](https://cmem.ai/pricing): free engine; $12/month or $99/year for Cloud Sync, excluding optional generation. | Strong incident evidence **and** a resolved competitor gap. Enable that option in the comparison. Sync is a different purchase from same-machine continuity. |
| [Claude Code #68593](https://github.com/anthropics/claude-code/issues/68593) describes overwriting an active ticket; [#24382](https://github.com/anthropics/claude-code/issues/24382) requests shared repository learning. [Copilot Memory](https://docs.github.com/en/copilot/concepts/prompting-and-context/copilot-memory) already checks repository citations against the current branch. | Keep task progress private to its worktree; allow reviewed knowledge to travel. Demonstrate a changed or missing reference in **uncommitted** work. Do not claim citation checks alone are new. |
| [Entire](https://www.entire.io/pricing) includes session storage and continuous memory free during early access. [WorkLedger](https://workledger-ai.com/pricing) includes all features free through ten people and quotes larger rollouts. [Context Mode](https://contextmode.ai/pricing) offers 10,000 requests/month free; $500/month pools ten million requests plus team rules and private memory. | A small team has credible free choices. The possible budget is for rollout, reliable host upgrades and measured rework avoided, not the right to store more text. No price here isolates the proposed outcome. |

An [operator’s public case study](https://github.com/alessandropcostabr/claude-mem-case-study) reports 22,718 observations over 68 active days on three machines and hundreds of silent daily search errors after a migration. This is one customized installation, not retention evidence for Debrief. It suggests a fallback offer: **inspect what the next agent will actually see and flag missing evidence**, without replacing the existing store. Test this if users refuse another writer or want deliberate resets.

### SDK alternatives and buying triggers

| Substitute and primary evidence | Commercial implication |
| --- | --- |
| [LangGraph](https://docs.langchain.com/oss/python/langgraph/persistence) separates thread checkpoints and durable stores. [CrewAI](https://docs.crewai.com/en/concepts/memory) includes scoped memory with local LanceDB by default. [OpenClaw](https://docs.openclaw.ai/concepts/memory) supports plain files and swappable memory plugins. | The incumbent is often code already deployed. Test an adapter preserving the existing runtime and files. Do not target a team happy with its checkpoint store. |
| [Memvid](https://github.com/memvid/memvid) offers single-file storage, Rust, Node and Python. [Agent Memory](https://github.com/agent-memory-lab/agent-memory) documents embedded Python/SQLite, scoped evidence, correction, deletion and dual-time reads. [Engram by aiconnai](https://github.com/aiconnai/engram) documents local SQLite/WAL and language clients. | Substantial overlap even after narrowing to embedded memory. Compare install, restart, branch isolation, corrected answers, upgrade and purge against a real implementation. Published features do not prove correctness or usage. |
| [Mem0](https://mem0.ai/pricing) lists 50,000 adds and 10,000 retrievals/month free with the builder’s model key, custom on-premises and support. [Hindsight](https://hindsight.ai/pricing) offers free self-hosting and metered cloud retain/recall at $10/$0.75 per million respective tokens. | Low-volume managed storage can be cheap. Removing model calls on write also removes work a buyer may expect, such as automatic extraction. Compare complete workloads including model, maintenance and migration costs. |
| [Supermemory](https://supermemory.ai/pricing) includes plugins and developer access free with $5 usage; Pro $19/month with $20 usage. [Zep](https://www.getzep.com/pricing/) lists free prototyping at 10,000 credits/month and Flex at $125/month for 50,000 credits, plus negotiated deployment options. | These offers bundle different units, retrieval and operation. They do not establish a price per local developer or a reason to license a Rust crate. |

**A real supplier change:** [Supermemory’s Scira account](https://supermemory.ai/blog/why-scira-ai-switched/) attributes migration from Mem0 to indexing reliability, latency and integration fit. [Scira’s code](https://github.com/zaidmukaddam/scira/blob/e1692f5bdec7ec3f6482a24e0c6cf9b483d810f9/lib/tools/supermemory.ts#L6) independently confirms the integration and per-user tags, not the vendor’s performance claims, revenue or the counterfactual. A hosted research application is a poor prospect unless it has a genuine local-deployment requirement.

## Distribution and commercial scale

**The earlier Debrief is the most relevant distribution test.** [npm metadata](https://registry.npmjs.org/debrief-cli) identifies the public package as `0xAysh/debrief`, first published September 27, with `0.1.0` tagged latest at observation. It is not this Rust workspace. Record exact revisions in comparisons: the [earlier source](https://github.com/0xAysh/debrief/blob/c31977d9eeaefcd55708054987e95320d95b5b75/README.md) and published build should not be assumed identical.

| npm package · daily registry counts summed by calendar month | October 2026 | November 2026 |
| --- | ---: | ---: |
| [debrief-cli](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/debrief-cli) | 44 | 22 |
| [claude-mem](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/claude-mem) | 116,296 | 542,321 |
| [@memvid/sdk](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/%40memvid%2Fsdk) | 35,325 | 36,658 |
| [@langchain/langgraph-checkpoint-sqlite](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/%40langchain%2Flanggraph-checkpoint-sqlite) | 524,358 | 769,891 |
| [mem0ai](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/mem0ai) | 1,012,567 | 985,751 |
| [supermemory](https://api.npmjs.org/downloads/range/2026-09-01:2026-11-30/supermemory) | 736,494 | 934,069 |

These are package fetches, not people, deployments, revenue or churn. Automation, dependency trees, plugin installs, updates and non-npm channels differ. Do not divide these rows to estimate share. The first two full months do **not** establish an audience for a rewrite. Instrument the voluntary path from seeing a demo to using a second handoff before optimizing install volume.

### What it would take to reach $100,000 recurring annually

**Planning exercise, low confidence in prices and conversion.** No credible population count measures repeated failed same-task transfers or products needing an offline evidence store. A global market-size estimate would be invented. Instead, work backward from an illustrative annual target at constant prices with no churn, discounts or expansion. A qualified contact is a distinct buyer with a demonstrated incident, a current workaround and authority to run a trial, not a download.

| Offer to test, not current pricing | Annual value | Paying accounts needed | Assumed qualified-to-paid | Qualified contacts needed |
| --- | ---: | ---: | ---: | ---: |
| Optional solo offer, $10/month | $120 | 834 individuals | 5% | 16,680 individuals |
| Supported coding rollout, $300/month up to 10 users | $3,600 | 28 teams | 5% | 560 teams |
| Embedded integration support, $6,000/year | $6,000 | 17 organizations | 2.5% | 680 organizations |

Round each division up. Halving conversion doubles required reach. At just 40 **qualified** contacts per track at the stated rates, the two business offers imply two teams ($7,200 annualized) or one organization ($6,000), not a company-scale forecast. Nothing here proves access to even 40 qualified accounts. Do not fund broad distribution until one channel produces qualified conversations repeatedly.

- **Coding economics:** at a hypothetical $75/hour of useful recovered time, $300 requires four net team-hours/month, or 24 avoided ten-minute repeats. Include time preparing handoffs, reviewing false warnings and installing upgrades. If there are too few incidents, keep it free or drop it.
- **SDK economics:** at a hypothetical $120/hour, $6,000 requires 50 hours/year of avoided engineering work before switching costs. At $100/hour delivery cost, 15 support hours/year consume 25% of that contract before sales, maintenance or infrastructure. An unlimited custom integration promise is unattractive. The [workspace](../Cargo.toml#L6) declares `MIT OR Apache-2.0`; test paid maintenance, not exclusive access to the same code.

## Two experiments, one product decision

**Next 30 days, proposed thresholds, not results.** Spend the first week collecting incidents and recruiting both cohorts. Test coding episodes in week two and reuse in weeks three and four. Run builder interviews in parallel, not a second implementation project. Record paid continuation when actually due, even if that is after day 30.

### Coding: sell the next correct action

1. **Source:** invite maintainers and teams using terminal agents, worktree managers and handoff skills through opt-in community posts or introductions. Show the same dirty checkout before and after a switch, including a stale instruction the receiving agent should ignore. Ask “Can you show the last time the next agent repeated work? What did your current tool miss?” Record all invitations, responses and exclusions.
2. **Screen:** eight frequent switchers and four single-host controls. Continue only if five switchers show two costly incidents each in 14 days and three supply replayable, redacted cases. Interview the engineering lead separately about approval, rollout and the cost of the workaround.
3. **Compare:** follow the [24-episode protocol](pre-vs-02-validation.md#how-to-earn-a-validation-claim), adding the strongest installed alternative with relevant settings enabled. Compare native resume, a short file or cue, earlier Debrief and a manually verified `Resume Packet` on identical inputs. Require no newly broken tasks and either three additional completions or at least 20% lower median time to correct action on paired successes without worse completion or cost. Stop on a privacy or integrity failure. If a file ties, distribute the file rather than a new store.
4. **Charge:** require five of eight target users to return voluntarily on three days in week two of usage and show avoided work. Offer the first five qualified team leads a $300 paid month for setup, host compatibility checks and a local rework report. Continue a paid team product only after two unrelated teams pay and at least one renews. If reuse is strong but nobody pays, keep the utility free and stop team feature work. If fewer than five buyers can be reached, record a distribution failure, not a pricing verdict.

### SDK: sell one maintenance burden removed

1. **Source:** seek ten maintainers through desktop-agent, local-first and workflow integration communities. Ask for a recent customer deployment, storage incident, existing stack, support hours, allowed dependencies, budget holder and release deadline. Exclude teams that simply want hosted extraction. Recruit one outside coding client and two unrelated non-coding teams; do not count `dk-coding` as outside demand.
2. **Observe:** first test a disposable integration against synthetic data, not a promised stable wire contract. Compare their store with a scoped write → restart → explanation → `Correction` → erasure → populated upgrade. Record independent engineering time, unassisted repeat use after a week, missing semantics, and the code they actually remove. A mock walkthrough can reject a design; it cannot qualify as adoption.
3. **Charge:** quote $1,500 for a bounded migration evaluation, credited against a $6,000 annual compatibility and upgrade agreement. Require two independent non-coding teams using the same interface without private SQL or a second correctness store, plus at least one funded evaluation before prioritizing the SDK. Require an actual annual agreement before treating support as recurring. If only one host wants it, maintain that adapter; if all need bespoke work, reject the general SDK hypothesis.

### Implications for the spec

This supports the sequencing concern in [PRV-00](../specs/PRE-VS-02-REVIEW.md), not a rejection of [ADR-0009](adr/0009-layered-memory-kernel-sdk-and-verticals.md). Separate internal extraction from selling the [PRE packet](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md). The internal module split can stand on engineering grounds. `Gate` tuning, `Claims`, graph storage, historical reasoning and a frozen wire contract each require their own evidence. For example, a repeated wrong action is not proof that concurrent edits require `Claims`.

**Do not pilot on private customer history yet.** The [working-tree findings](pre-vs-02-validation.md#what-works-and-what-breaks-today) include Scope selection, turn identity and disclosure risks. Use redacted reproductions until resolved. Do not promise reliable verification without atomic multi-`Anchor` behavior, or safe upgrades and deletion while the relevant [review findings](../specs/PRE-VS-02-REVIEW.md) remain open. No normative document changes here.

## Reproduce the survey comparison

Source: Stack Overflow Developer Survey 2026, [public archive and schema](https://github.com/StackExchange/Survey/tree/9dd5c163b7ec09ce5503f711c37a99dbd80ff3c7/packages/archive/2026). Database: [ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/); contents: [DbCL 1.0](https://opendatacommons.org/licenses/dbcl/1-0/). Original, unweighted cross-tabs. Use the actual Git LFS CSV, not its pointer. Run this Python 3 block beside `survey_results_public.csv`; only aggregate counts are printed. The subgroup limits are sensitivity checks, not survey eligibility rules.

```python
import csv
import hashlib
from collections import Counter, defaultdict
from pathlib import Path

source = Path('survey_results_public.csv')
assert hashlib.sha256(source.read_bytes()).hexdigest() == 'ad520b4d5d71f240141e63f0d6f81a3b1898cbdc69efe9ea985496533b15fc2c'
totals = defaultdict(Counter)

def choices(row, field):
    return set(row[field].split(';')) - {'', 'NA'}

with source.open(encoding='utf-8-sig', newline='') as stream:
    for row in csv.DictReader(stream):
        hosts = choices(row, 'AICodeAgentHaveWorkedWith')
        problems = choices(row, 'ContextProblems')
        work = choices(row, 'ContextWork')
        roles = choices(row, 'PurchasePower')
        daily = row['AIFreq_1'] == 'Daily'
        wrong = 'AI tools use the wrong context' in problems
        copied = 'Copy and paste information between tools' in work
        pair = {'Claude Code', 'OpenAI Codex'} <= hosts
        authority = any(role.startswith(('I make the final', 'I approve or manage')) for role in roles)
        memory = choices(row, 'AIMemHaveWorkedWith')
        frameworks = choices(row, 'AIOrchHaveWorkedWith')
        languages = choices(row, 'LanguagesHaveWorkedWith')
        bindings = bool(languages & {'TypeScript', 'Rust'})
        totals['survey'].update(rows=1, daily=daily, memory=bool(memory), all_nine=len(memory) == 9,
                                past_or_intent=bool(memory or choices(row, 'AIMemWantToUseNext6Months')))
        if daily and hosts and problems and work:
            count = len(hosts)
            groups = dict(base=True, one=count == 1, two=count == 2, multi=count >= 2,
                          few=2 <= count <= 4, pair=pair, pair_few=pair and count <= 4)
            for name, eligible in groups.items():
                if eligible:
                    totals[name].update(rows=1, wrong=wrong, copied=copied, overlap=wrong and copied)
            if count >= 2 and wrong and copied:
                spending = choices(row, 'AIToken') if authority else set()
                totals['overlap'].update(roles=bool(roles), authority=authority, spending=bool(spending),
                    reset=any(answer.startswith('Start new AI chats') for answer in work),
                    individual=row['AIRetain'] == 'Just me', refuse=row['AIRetain'].startswith('I do not want'),
                    increased=any(answer.startswith('Increased spending') for answer in spending),
                    caps=any(answer.startswith('Set limits on AI tool') for answer in spending))
        if memory and frameworks:
            for name, limit in [('sdk', False), ('restricted', True)]:
                if limit and max(len(memory), len(frameworks)) > 3:
                    continue
                totals[name].update(rows=1, roles=bool(roles), authority=authority, languages=bool(languages),
                    python='Python' in languages, ts='TypeScript' in languages, rust='Rust' in languages,
                    either=bindings, python_neither='Python' in languages and not bindings)

for name, counts in totals.items():
    print(name, dict(counts))
```
