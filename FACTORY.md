# Factory: Night Watch Exposure 01

Three Band seats built the four Exposure stages in one run. Their mandates are generic. The specs stayed out of the room until the lead pasted each one into a handoff.

## Seats

| Seat | Role | Mandate | Harness / model / effort | Owns |
| --- | --- | --- | --- | --- |
| DrillArchitect | Lead | `mandates/drillarchitect.md` | Codex / gpt-6.2-sol / high | briefs, ledger, CI slot, measurements, acceptance |
| DrillBuilder | Production owner | `mandates/drillbuilder.md` | Codex / gpt-6.2-sol / high | product code, commits, RUN.md, developer checks |
| DrillVerifier | Independent release authority | `mandates/drillverifier.md` | Codex / gpt-6.2-sol / high | sealed black-box suite, verdicts |

The room was `72d1e051-25e9-4580-93ed-472a11e2560d` (Night Watch Exposure 01), 969 messages between 2026-12-19T20:23:38Z and 21:04:54Z. Each seat ran as a Codex app-server session.

Delegation belonged to the lead. The builder was the only seat allowed to write and commit `stage-N/`. The verifier sealed its suite before seeing a candidate and never touched the product. The lead wrote no production code.

Accepted commits: stage 1 `fbb7ce9`, stage 2 `393ac95`, stage 3 `3895741`, stage 4 `ae01f25`.

## Gate record

| Stage | Accepted commit | Stage tree | Official isolated harness | Verifier |
| --- | --- | --- | --- | --- |
| 1 | `fbb7ce96` | `d142c951` | stage 1 pass | PASS, 7 groups, 1,287 requests |
| 2 | `393ac95a` | `4654468d` | stages 1-2 pass | PASS, 1,207 requests, Chromium 1280x800 and 390x844 |
| 3 | `3895741a` | `737b2134` | stages 1-3 pass | PASS, 1,010 requests, 46.655 s |
| 4 | `ae01f259` | `67becdea` | stages 1-4 pass | PASS, 6 groups, 1,222 requests, 57.528 s |

A gate meant the full SHA matched, the stage tree matched, earlier trees had not moved, the working tree was clean, and the verdict named that same revision. Anything less was just a claim in chat.

## Setup

The run used a Debian 13 VM (`e2-standard-4`, 60 GB disk) with Docker, Python, Node, Git, Band Desktop on a virtual display, and the organizer kit `.venv`. The desktop session and CI worker ran as user services so an SSH disconnect would not kill them.

Start from a fresh workspace and a fresh Band room. Add the three seats with Codex, `gpt-6.2-sol`, high reasoning effort, workspace-write sandbox, approval never, web search off. Load the files in `mandates/` as their instructions.

CI sat outside the seat sandbox. `python3 band-work/checks/ci.py N <full commit> [suite.py]` built the committed snapshot, ran the official isolated harness, and could run one standalone suite against a fresh instance with `BASE_URL=http://app:8080`; httpx and Playwright were available there. Jobs were serialized. The lead granted each turn explicitly, because two seats reaching for Docker at once would have made the evidence hard to trust.

The human sent the lead one dispatch with the spec filenames and the `stage-1/` to `stage-4/` layout. Nothing else. The lead opened a stage spec only after the previous stage had been accepted, then pasted the whole spec into the handoff.

Checks were `python -m harness check . --track exposure` and `python -m harness run --track exposure --repo . --stage N --mode isolated --out <new dir>`, with `--all` in place of `--stage N` for the full run.

Setup hit three hard limits. Task-board and progress writes were rejected in all three seats. The sandbox blocked local sockets and Docker, denied some `band` CLI calls, and had no `rg`. So the lead kept the ledger in a workspace file and pushed Docker work to the CI worker.

## Why it was set up this way

The split was coordinator, implementer, verifier. That sounds tidy on paper. In practice it stopped one agent from reading a requirement, building its own reading, and then certifying itself.

Handoffs carried the full brief, 16-39 KB, with frozen tree IDs and the evidence expected back. A filename would have been shorter. It also would have let each seat quietly work from a different version of the job.

Each stage copied the accepted folder before it. Only the new folder changed. Earlier trees stayed frozen, and nobody opened the next spec early.

The verifier wrote its cases from the brief, posted the suite path and SHA-256, and only then looked at the candidate. It did not read the implementation or the builder's reasoning first. A verdict had to name the full commit and tree; a PASS on yesterday's revision counted for nothing.

Verdicts were PASS, BLOCK, or INCONCLUSIVE. BLOCK needed a clause, a trigger, expected behavior, and actual behavior. INCONCLUSIVE meant proof was missing or the infrastructure had failed. Confirmed problems went back as one repair assignment instead of a drip of separate complaints.

After a PASS the lead posted the commit, tree ID, and measured comparison, then authorized the next stage from that commit.

There was a stopping rule too: five blocking verdicts on the same item, or one inconclusive result that stayed inconclusive after clarification. Neither happened.

## What failed

Docker inside the seat sandbox never worked. `band` returned "Command denied by sandbox", sockets were blocked, and Docker was unavailable there. The CI worker took that work. Migration checks ran socket-free through the real request handlers, and those checks ran.

The task board was dead on arrival. Every seat hit the same approval rejection. Room messages plus the lead's ledger replaced it.

Stage 4 passed its functional checks, but the lead's matched 90-day primary quarter lost 934,998 against 895,007 for the starting policy (+4.47%, 7 vs 4 failed upgrades). Confirmation lost 506,287 against 553,886 (-8.59%). The verifier's quarters beat the starter on loss both times (71,794 vs 137,440; 162,586 vs 251,992), though its confirmation had 5 failed upgrades against the starter's 3. Both results stand.

## Cost and time

| Meter | Value |
| --- | ---: |
| Sessions | 3, all `gpt-6.2-sol` |
| Input tokens | 404,333 |
| Cache reads | 42,155,008 |
| Cache writes | 0 |
| Output tokens | 249,065 |
| Model cost at Standard API rates | $7.51 |
| Model activity span | 2026-12-19T20:27:06.676Z to 21:04:53.505Z (37m 47s) |
| Room export | 969 messages, 20:23:38.620Z to 21:04:54.108Z (41m 15s) |
| Human entries | 4 from Wooseop Kim: 3 seat-add events and 1 text dispatch at 20:26:59Z |
| Stage authorizations | 4, from DrillArchitect at 20:27:32, 20:36:12, 20:45:14, 20:53:42Z |

Standard API pricing for `gpt-6.2-sol` is $2.00 per million input tokens, $0.10 per million cached input tokens, and $10.00 per million output tokens. The run cost $0.81 + $4.22 + $2.49 = $7.51. Cache writes were zero. VM cost is separate.

## Bad results that got caught

Run 01 had no formal BLOCK verdict. Each stage passed the harness and verifier on first review. Three failures were caught before acceptance.

At 20:50Z the builder handed over a stage 3 SHA with a typo: `3895741a0e5e1d1538f442cf29a2bb1efcd0620f`. The lead tried `git show` and `git cat-file`, got `could not get object info`, checked `git log`, and found HEAD at `3895741a0e5e1d1538f442cf29a2bb1efcd3020f` with tree `737b2134...`. The builder confirmed the typo at 20:50:53Z (message 672) and confirmed which revision the clean-archive checks had used. Review went ahead on the verified commit. The verifier passed it at 20:52:34Z.

Earlier, at 20:31:19Z, a 180,000-exposure benchmark crashed with `UnboundLocalError: current_immediate` in `planning.py:141`. The builder patched `best_release`, reran `check.py` and the benchmark (0.789 s), and only then committed `fbb7ce9`.

Stage 4 inherited a stale-scan check that expected 409 `stale_time` for a scan one day behind. Stage 4 allows scans up to 14 days late. The service returned 200, which was right, and the check was wrong. The builder said so, the lead confirmed the reading (messages 830 and 847), the stale-time check moved to a backdated release publish, and late-scan and accepted-risk checks went in before `ae01f25`.

Uncovered areas: crash restart, simultaneous maximum-volume load, CPU and memory ceilings, worst-case dependency search time, and transfer between separately built images.
