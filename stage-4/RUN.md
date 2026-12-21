# Run Exposure Stage 4

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . &&
docker run --name exposure-stage-4 --init -e PORT=8080 -p 127.0.0.1:8080:8080 \
  -v exposure-stage-4-data:/var/lib/exposure exposure-stage-4
```

Check readiness with `curl -fsS http://localhost:8080/health`. Open
`http://localhost:8080/dashboard` and enter the ops token to see the current fleet.
The app serves all dashboard assets locally.

Use `POST /_test/reset` to initialize callers and deployments or `POST /_test/import`
to restore an authenticated export. Keep the named volume mounted at
`/var/lib/exposure` when replacing a container. SQLite commits mutations and stored
refusals before returning their responses. The journal restores the current fleet and
historical indexes on startup.

## Transfer state from Stage 3

Start both services with the same private transfer key file mounted into each at
`/run/exposure-transfer.key`. Add these options to both Docker run commands.

```sh
--mount type=bind,src="$PWD/exposure-transfer.key",dst=/run/exposure-transfer.key,readonly \
-e EXPOSURE_TRANSFER_KEY_FILE=/run/exposure-transfer.key
```

Use separate data volumes and host ports. With Stage 3 on port 8081 and Stage 4 on
port 8080, transfer the export.

```sh
umask 077
curl -fsS http://localhost:8081/_test/export -o exposure-export.json &&
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary @exposure-export.json http://localhost:8080/_test/import
```

Exports contain credentials. Containers started from the same image share a key by
default. Use the same configured key for both images when transferring across builds.
An existing service can be restarted with a shared key and its original data volume
before exporting. Keep the export and key private.

Migrated advisories have no amendments, withdrawals, or acceptances. Old completed
requests retain their exact response shape. The import sets the earliest day for new
scans and `known` reads to the source's highest accepted day. It preserves the source
`as_of` floor, so earlier effective history is still readable where the source allowed
it. Stage 4 re-exports preserve all three floors.

## Effective history and accepted risk

A scan can arrive up to 14 days late. It changes the effective history from its scan
moment to the next scan for that deployment. A late scan response shows the deployment's
latest effective packages and highest scan day.

Use `as_of` to read deployment, exposure or summary records at the end of an earlier day.
Add `known` on summary and exposure reads to use the accepted-request prefix that existed
at the end of that knowledge day. Without `known`, historical reads incorporate later
corrections, including retrospectively reported exploitation. A severity amendment
recalculates the deadline of a continuing exposure from its original opening day.

Accepted exposures remain visible. The acceptance suppresses overdue status and risk
weight through its inclusive end day. It also removes the exposure from required plan
work during that window. If an upgrade fails or is skipped, the installed version remains
the one reported by the latest scan.

## Planning policy

The planner uses a seven-day risk forecast for eligible targets, including the expected
end of any acceptance within that period. It accounts for shared slots and verifies
dependency constraints for upgrades carried out together. The starting comparator uses
the specified ranking, single-upgrade walks and minimum-bundle fallback, with accepted
exposures omitted from the list. The exact dependency search has input-dependent cost.

In the included matched 90-day fixture, both policies ignore the exposure accepted
through the end of the quarter and have one slot on the first day. The starting policy
selects the oldest version that closes its highest-weight eligible exposure and loses
78,240. Production selects the version that closes both eligible exposures and loses
zero in that fixture.

## Developer checks

Run from this directory with Python 3.13 and Node.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 check.py ../stage-1
PYTHONDONTWRITEBYTECODE=1 python3 check_stage3.py ../stage-2
PYTHONDONTWRITEBYTECODE=1 python3 check_stage4.py ../stage-3
node check-dashboard.js
```

The Python checks drive HTTP parsing and handlers over in-memory streams. The optional
directory arguments enable migration checks against the actual earlier implementations.
Stage 4 history is also checked against an independent replay of randomized receipt
logs. The JavaScript check exercises dashboard actions in a simulated DOM.
