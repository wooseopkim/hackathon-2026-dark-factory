# Run Exposure Stage 2

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-2 . &&
docker run --name exposure-stage-2 --init -e PORT=8080 -p 127.0.0.1:8080:8080 \
  -v exposure-stage-2-data:/var/lib/exposure exposure-stage-2
```

Check readiness with `curl -fsS http://localhost:8080/health`. Open
`http://localhost:8080/dashboard` in your browser and enter the ops token.
The page and its assets are served from the app. It retains the active token in page memory
and keeps the selected ecosystem when refreshing.

The service starts with an empty fleet. Initialize it with `POST /_test/reset` or restore
an authenticated export with `POST /_test/import`. Keep the named volume mounted at
`/var/lib/exposure` when replacing a container. SQLite commits accepted mutations and
stored refusals before the service sends their responses.

## Transfer state from Stage 1

Start both services with the same private transfer key file mounted into each at
`/run/exposure-transfer.key`. Add these options to both Docker run commands.

```sh
--mount type=bind,src="$PWD/exposure-transfer.key",dst=/run/exposure-transfer.key,readonly \
-e EXPOSURE_TRANSFER_KEY_FILE=/run/exposure-transfer.key
```

Use distinct data volumes and host ports. With both services using the shared key, export
from Stage 1 and send that JSON to Stage 2's import endpoint.

```sh
umask 077
curl -fsS http://localhost:8081/_test/export -o exposure-export.json &&
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary @exposure-export.json http://localhost:8080/_test/import
```

Exports contain credentials. Protect the file and use the same key on the destination
that authenticated the export. By default, containers from the same image share a key.
Separately built images, including the Stage 1 and Stage 2 images, need the configured
shared key for portable exports. A Stage 1 service with existing state can be restarted
with that key before export. Keep its data volume attached.

Imported packages belong to `plain`. New reads include their ecosystem. Retried requests
that completed in Stage 1 retain their original response shape, even after Stage 2 exports
and reimports the journal.

## Planning policy

The planner compares eligible releases according to their ecosystem. It scores the net
change in fleet risk for the plan day and the following six days. The forecast credits
closed advisories, includes risk from newly opened advisories, and accounts for known
deadlines, exploitation flags and criticality. It excludes frozen deployments and
yanked targets.

For a shared slot, the planner combines the forecast savings from eligible deployments
that can use the same release. It assigns the highest-scoring slot first and updates a
slot's score as deployments take other releases. It prefers greater closure counts on
equal scores and uses a deterministic package and release order for remaining ties.
When only risk-increasing options remain, it still fills capacity wherever a legal
upgrade closes an exposure. Scanner reports determine what is actually installed.

The forecast cannot account for future scanner, feed or operations updates. The included
90-day shared-slot fixture compares the specified starting policy, which uses its only
slot on the highest-weight individual exposure, with production, which uses the slot to
upgrade two deployments. Starting loss is 130,400 and production loss is 112,860.

## Developer checks

Run `PYTHONDONTWRITEBYTECODE=1 python3 check.py` with Python 3.13. Pass the path to the
accepted Stage 1 directory to also verify migration against an actual Stage 1 server
implementation. For the repository layout, use `python3 check.py ../stage-1` with the
same environment variable.

Run `node check-dashboard.js` to exercise dashboard loading, authorization failure,
filtering, refresh and exact integer display in a simulated browser DOM. The Python
check verifies the dashboard route and local assets through the HTTP parser.
