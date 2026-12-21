# Patch Me If You Can

- Team: LOVELACE (Wooseop Kim @wooseopkim)
- Track: Exposure

Exposure picks which vulnerabilities to patch when the fleet has more work than daily patch slots. Three autonomous agents collaborated in one Band room as the requirements evolved over four stages. Start with [Stage 4](stage-4/RUN.md) to run the app, [FACTORY.md](FACTORY.md) for how the agents worked together, or [room.json](room.json) for the full conversation.

## Repo map

- `mandates/`: Generic seat mandates: `drillarchitect.md`, `drillbuilder.md`, `drillverifier.md`
- `stage-1/`: API, fleet state, daily patch planner, SQLite journal, Dockerfile, RUN.md
- `stage-2/`: Four ecosystems with their own version rules, shared slots, `/dashboard`
- `stage-3/`: Package requirements, `via`, end-of-day `as_of` history
- `stage-4/`: Advisory amendments and withdrawals, late scans, `known` reads, accepted risk
- `room.json`: Native Band room export: 969 messages, room `72d1e051-25e9-4580-93ed-472a11e2560d`
- `usage.json`: Model usage export: 3 sessions, `gpt-6.2-sol`
- `FACTORY.md`: Seat setup, design choices, failures, cost, rejection handling

## How to run stages

Each `stage-N/RUN.md` has the full commands. Stage 4 is the main demo.

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 --init -e PORT=8080 \
  -p 127.0.0.1:8080:8080 \
  -v exposure-stage-4-data:/var/lib/exposure exposure-stage-4
curl --retry 5 --retry-connrefused -fsS http://127.0.0.1:8080/health
```

- `EXPOSURE_DB` defaults to `/var/lib/exposure/exposure.sqlite3` in the image. Keep `/var/lib/exposure` on a named volume across container replacement.
- `GET /dashboard` is served on stages 2-4. A new service has an empty fleet; initialize with `POST /_test/reset`, and move state with `/_test/export` and `/_test/import`.
- Cross-build transfer needs the same key file in both containers: mount it and set `EXPOSURE_TRANSFER_KEY_FILE`. Exports contain credentials.
- To carry a fleet from `stage-(N-1)` into `stage-N`, follow the transfer section in `stage-N/RUN.md`.

## How to run checks

From each stage directory (Python 3.13; Node for stages 2-4):

```sh
# stage-1
PYTHONDONTWRITEBYTECODE=1 python3 check.py
# stage-2
PYTHONDONTWRITEBYTECODE=1 python3 check.py ../stage-1 && node check-dashboard.js
# stage-3
PYTHONDONTWRITEBYTECODE=1 python3 check.py ../stage-1
PYTHONDONTWRITEBYTECODE=1 python3 check_stage3.py ../stage-2 && node check-dashboard.js
# stage-4
PYTHONDONTWRITEBYTECODE=1 python3 check.py ../stage-1
PYTHONDONTWRITEBYTECODE=1 python3 check_stage3.py ../stage-2
PYTHONDONTWRITEBYTECODE=1 python3 check_stage4.py ../stage-3 && node check-dashboard.js
```

## Official harness

Run from the root of the [organizer kit](https://github.com/band-ai/starfield-buildathon-2026) with its `.venv` activated and Docker running. Set `REPO` to the absolute path of this submission, not the kit. Each `--out` must name a new directory.

```sh
REPO=/absolute/path/to/submission
OUT=$(mktemp -d)
python -m harness check "$REPO" --track exposure
python -m harness run --track exposure --repo "$REPO" \
  --stage 4 --mode isolated --out "$OUT/stage-4"
# all four stage folders
python -m harness run --track exposure --repo "$REPO" \
  --all --mode isolated --out "$OUT/all"
```
