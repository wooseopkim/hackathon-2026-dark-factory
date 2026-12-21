# Run Exposure Stage 1

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 . &&
docker run --name exposure-stage-1 --init -e PORT=8080 -p 127.0.0.1:8080:8080 \
  -v exposure-stage-1-data:/var/lib/exposure exposure-stage-1
```

Check readiness from another terminal with `curl -fsS http://localhost:8080/health`.
The application uses Python's standard library and needs no outbound access at runtime.

The service starts with an empty fleet. Initialize callers and deployments using
`POST /_test/reset`. Keep the named volume mounted at `/var/lib/exposure` to retain state
when replacing the container. The service commits accepted mutations and stored refusals
to SQLite before returning their responses. The journal restores the fleet and previous
idempotent responses at startup.

State exports include tokens and must be handled as credentials. Containers from the same
image can exchange exports. To exchange exports between separate builds, mount the same
private key file in both and point `EXPOSURE_TRANSFER_KEY_FILE` to it before exporting and
importing. When running Python directly without a key file, the database keeps its own
transfer key.

## Planning policy

The planner examines each eligible deployment and package that has an open exposure. It
scores released newer versions that fix at least one open exposure by the projected change
in total risk over the plan day and the following six days. It includes newly exposed
advisories as a cost, preserves deadlines for exposures that would continue, and applies
the overdue multiplier when a deadline passes within the forecast. It takes the best
version per deployment and package, then spends the available slots in descending order
of risk saved. Ties favor closing more exposures, then lower deployment and package IDs.
For otherwise tied versions of one package, it picks the oldest. It fills slots from
feasible candidates even when their projected risk savings are zero or negative.

The forecast uses known advisories, exploitation flags and deployment criticality. Later
scans, changes and feed updates can alter the outcome. The API only records the plan.
Scanner reports determine whether deployments have upgraded.

`planning.starting_plan` implements the starting policy for comparison. In the included
90-day fixture, one eligible slot can close a severity-90 advisory with version `1.1.0`
or both that advisory and a severity-80 advisory with `1.2.0`. The starting policy yields
a loss of 78,240 and the production policy yields zero on that fixture.

## Developer checks

Run `PYTHONDONTWRITEBYTECODE=1 python3 check.py` with Python 3.13. This drives the same
HTTP parser and handlers over in-memory streams. It checks validation, authorization,
exposure transitions, plan behavior, concurrent retries, restart, and state transfer.
It also checks for persistence across an abrupt subprocess exit.
