# Run Exposure Stage 3

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-3 . &&
docker run --name exposure-stage-3 --init -e PORT=8080 -p 127.0.0.1:8080:8080 \
  -v exposure-stage-3-data:/var/lib/exposure exposure-stage-3
```

Check readiness with `curl -fsS http://localhost:8080/health`. Open
`http://localhost:8080/dashboard` and enter the ops token to see the current fleet.
The service hosts the dashboard and its assets.

Use `POST /_test/reset` to initialize an empty fleet or `POST /_test/import` to restore
an authenticated export. Keep the named volume mounted at `/var/lib/exposure` when
replacing the container. SQLite commits mutations and stored refusals before the service
returns their responses. At startup the journal rebuilds the current fleet and
end-of-day indexes.

## Transfer state from Stage 2

Start both services with the same private key file mounted into each at
`/run/exposure-transfer.key`. Add these options to both Docker run commands.

```sh
--mount type=bind,src="$PWD/exposure-transfer.key",dst=/run/exposure-transfer.key,readonly \
-e EXPOSURE_TRANSFER_KEY_FILE=/run/exposure-transfer.key
```

Use separate data volumes and host ports. With Stage 2 on port 8081 and Stage 3 on port
8080, transfer the export.

```sh
umask 077
curl -fsS http://localhost:8081/_test/export -o exposure-export.json &&
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary @exposure-export.json http://localhost:8080/_test/import
```

Exports contain credentials. By default containers built from the same image already
share a key. To transfer across separately built images, use the configured key that
authenticated the export. An existing service can be restarted with the shared key
and its original data volume attached before generating the export.

Imported releases from Stage 2 require nothing. Old retry responses retain their
original shape. After Stage 2 import, the earliest readable day is the highest accepted
day in that export. Later Stage 3 exports preserve that floor. Authenticated Stage 1
exports still import, with their packages in `plain`.

## Dependencies and historical reads

Publish a release with `requires` to declare ranges on other packages in its ecosystem.
Scans still report what is installed. Exposure `via` lists the installed top-level
packages that reach the exposed package through declared requirement links.

Use `as_of` on `GET /summary`, `GET /exposures`, and
`GET /deployments/{deployment_id}` to read an end-of-day view. Same-day requests
contribute in acceptance order. The historical view keeps the opening day of a
continuing exposure and reports a new opening after a close and reopen.

## Planning policy

The Stage 2 risk forecast proposes eligible targets and accounts for shared slots.
Stage 3 checks each proposal against the requirements of upgraded packages and
requirements on them. It adds compatible upgrades together when a target needs
supporting changes. If capacity remains, it considers alternative releases and searches
for additional legal bundles that close exposures.

For each failed requirement involving a fixed choice, the search tries eligible
upgrades for the other package. Conflicting fixed choices, missing required packages,
and exhausted slot budgets rule out a branch. The search leaves unrelated pre-existing
requirement failures alone. It does not set a search cutoff that could skip a legal
bundle. Time depends on how many compatible release combinations the deployment has.

The starting comparator walks ranked exposures for legal individual fixes, then tries
minimum-size fixing bundles when a walk adds nothing. In the included 90-day joint
upgrade fixture, both policies have two slots and must upgrade a library and its client
together. The starting policy chooses the oldest library version that closes the
highest-weight exposure and loses 78,240. Production chooses a library version that
closes both exposures and loses zero on that fixture.

## Developer checks

Run from this directory with Python 3.13 and Node.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 check.py ../stage-1
PYTHONDONTWRITEBYTECODE=1 python3 check_stage3.py ../stage-2
node check-dashboard.js
```

The Python checks drive the HTTP parser and handlers over in-memory streams. The
directory arguments are optional and enable migration checks against the actual earlier
stage implementations. The Stage 3 checks also compare both planners with exhaustive
legal assignments on small dependency graphs. The JavaScript check uses a simulated
DOM for dashboard loading, filtering, refresh and credential failure.
