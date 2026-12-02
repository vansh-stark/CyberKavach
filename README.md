# CyberKavach backend

Flask + SQLite backend and a connected copy of your existing dashboard. The original
`C:\Users\bansa\Desktop\CyberKavach_Project1` is unchanged.

## Run on Windows

From `C:\Users\bansa\Desktop\major_new`:

```powershell
# The virtual environment is already installed on this machine.
.venv\Scripts\python.exe run.py
```

Open **http://127.0.0.1:5000**. Stop with Ctrl+C. Do not open the HTML directly or
run the old Node server on the same port.

On a fresh machine with Python installed:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe run.py
```

The database is created automatically in `instance/cyberkavach.sqlite3`.
The default database starts empty. `run.py` automatically loads a trained bundle
from `models/rf-v1` when present; `CYBERKAVACH_MODEL_DIR` overrides that choice.
The downloaded dataset stays in your Downloads folder and is not copied here.

## Try it

### AI Insights

Run a simulation, open **AI Insights**, choose a flow and click **Explain prediction**.
Alternatively select a row in Live Traffic and click **Explain prediction** in its
details panel. Refresh retrieves the latest 200 model-predicted flows from the
current simulation. Empty, loading and failure states are shown explicitly.

The backend uses Tree SHAP with tree-path-dependent feature perturbation on each
Random Forest after applying its saved preprocessing. Stage 1 explains the ATTACK
probability, including for benign decisions. Stage 2 explains the predicted attack
class only when the flow passed stage 1. It is a conditional score, not a joint
probability or a measure of detection accuracy.

Each panel shows the eight strongest signed feature contributions, observed values,
the baseline score, predicted score and aggregate contribution of the other features.
Effects are probability percentage points, not percentages of feature importance.
Every explanation is checked against the actual classifier probability before it
is returned. Values explain model behavior, not causation; correlated features can
share attribution. Baselines reflect the fitted trees, not real-world attack prevalence.

`GET /api/flows/<id>/explanation` serves explanations for the current run, rejects
synthetic labels and mismatched model versions, and caches up to 64 results per
server process. One explanation is calculated at a time; concurrent requests get a
retry message. Computation happens on demand, not for every simulated flow.
Dependencies are included in `requirements-ml.txt`.

Verify with `.venv\Scripts\python.exe tools/verify_explanations.py`.
Method reference: [SHAP TreeExplainer documentation](https://shap.readthedocs.io/en/latest/generated/shap.TreeExplainer.html).

### Lightweight CSV replay (recommended)

The `scenarios` folder now contains eight ready-to-run CSV scenarios, 1,000 rows
each, about **3.2 MB total**: benign, DoS, DDoS, PortScan, BruteForce, WebAttack,
Bot, and mixed. The mixed scenario contains 700 benign rows and 50 of each attack.
No PCAP or new download is needed. These files were sampled from the existing
downloaded dataset using bounded 10,000-row chunks and seed 42; finite feature
rows were retained and per-scenario duplicates removed. Mixed reuses rows from
the individual scenarios, so scenarios are not independent samples.

1. Open http://127.0.0.1:5000 and refresh the page.
2. In **Lightweight CSV replay**, choose a scenario (default: Mixed).
3. Choose 1–1,000 flows and a target rate of 1–25 flows/sec (default: 5).
4. Click **Start CSV replay**. **Stop** cancels the current job.

The main **Start Simulation** and **Stop Simulation** buttons also use these CSV
controls. PCAP replay remains available in the collapsed optional section.
Rate is a maximum target: actual throughput includes inference/database time.
The original large dataset is not read during replay; only the selected small
CSV and trained model are used. Inference uses one CPU worker per classifier.

Each saved record contains the actual label, prediction, correctness, binary
detection outcome and original dataset filename/row. Labels and provenance never
enter `detector.predict`; only the 78 numeric training features do. The controls
show correct/incorrect class predictions, detected attacks, correct benign flows,
false alarms and missed attacks. A wrong attack class counts as a detected attack
but an incorrect class prediction.

The ML CSVs do not contain original IP addresses/protocol metadata: the UI shows
`Unavailable` addresses and uses 0/OTHER placeholders, flagged by
`metadataUnavailable:true`. These are not actual network connections. No packets
are transmitted and no firewall rules are applied.

**Demonstration only:** samples come from the training corpus and may overlap
training rows. Replay scores are not independent evaluation or live accuracy.
Job counters reset for each run and on server restart; saved records remain in
SQLite. Replaying again adds another set of records. Only one CSV job can run at
a time per process. Large historical databases may eventually need retention.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/csv-replay/scenarios` | Scenario descriptions and label distributions |
| POST | `/api/csv-replay` | `{"scenario":"mixed","limit":1000,"flowsPerSecond":5}` |
| GET | `/api/csv-replay` | Progress and label-comparison counts |
| POST | `/api/csv-replay/stop` | Cancel current CSV replay |
| GET | `/api/flows?source=csv` | Saved predictions and ground-truth labels |

Verify the eight scenarios against the saved model in an isolated database:

```powershell
.venv\Scripts\python.exe tools/verify_csv_replay.py
```

To generate another sample set, use `tools/prepare_scenarios.py --data <dataset-folder>
--output <new-empty-folder>`. The supplied scenarios are already prepared.

### Offline PCAP replay

Live capture is not required. Install `requirements-pcap.txt`, start the backend,
and use the **Offline PCAP replay** controls at the top of the dashboard:

1. Place `.pcap` / `.pcapng` files in `captures`, or set `CYBERKAVACH_PCAP_DIR`
   to the folder containing your captures before starting `run.py`.
2. Click **Refresh PCAP files** and select a file.
3. Set **Packet limit** (default 20,000) and **Flows/sec** (default 10).
4. Click **Start replay**; use **Stop replay** to cancel.

The flow rate controls display/persistence pacing, not original packet timing.
Feature calculations always use original capture timestamps. The reader streams
from disk; it never sends packet data to the network or executes captured payloads.
It retains packet metadata only, not packet payloads, in flow state and the database.
The API returns packet counts, skipped packets, saved flows, errors and completion
status. One job runs per server process; status is in memory and resets on restart.
Saved flow records remain in SQLite. Run this local app as a single process.

The small included `demo-generated.pcap` is a **synthetic protocol fixture**, not
a real benign/attack dataset. Recreate it with:

```powershell
.venv\Scripts\python.exe tools/make_demo_pcap.py
.venv\Scripts\python.exe tools/verify_replay.py
```

Download real captures from the [official CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html).
Monday is benign (~11 GB); Friday (~8.3 GB) includes bot, port-scan and DDoS
activity mixed with normal traffic. The other days contain additional attacks.
The raw `.pcap` files are separate downloads from the `.pcap_ISCX.csv` files you
already have. See [capture instructions](captures/README.md). No large public
dataset PCAP has been downloaded or tested in this workspace yet.

**Feature compatibility:** the built-in `cyberkavach-pcap-v1-experimental` extractor
emits all 78 required fields, computes durations/IAT/active/idle values in
microseconds and uses transport payload sizes for packet-size statistics. It is
not certified equivalent to the original CICFlowMeter version used for the CSVs.
Known conventions that require parity evaluation include first-packet handling,
sample variance, active-period finalization, bulk/subflow counting, and TCP closure.
Every stored PCAP result carries `featureParityValidated:false`; automatic response
rules do not run on these experimental predictions. Existing CSV holdout scores
must not be used as PCAP detection scores.

Supported traffic: direct IPv4/IPv6 TCP and UDP. Other protocols, IPv4 fragments,
truncated transport captures and packets with backward timestamps are skipped and
counted. IPv6 extension chains and fragmented streams are not reassembled.
Bidirectional flows close on RST/two FIN flags, after 30s inactivity, after 120s
duration, or at EOF. Resource limits split flows at 2,000 packets per flow or
2,000 active flows; `flowEndReason` records these splits. Packet-limit truncation
is reported. These choices can differ from training extraction and affect results.

PCAPs do not inherently supply per-flow ground-truth labels. Filenames or attack
schedules alone are not sufficient to compute accuracy. CIC-IDS2017 PCAP replay
also overlaps the training corpus, so use it for demonstration, not independent
generalization claims. Next, compare flow vectors with the original extractor
on identical packets, or retrain and evaluate using this extractor consistently.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/replay/files` | PCAP files in the configured folder |
| POST | `/api/replay` | Start: `{"file":"demo-generated.pcap","packetLimit":20000,"flowsPerSecond":10}` |
| GET | `/api/replay` | Progress and errors |
| POST | `/api/replay/stop` | Cancel current replay |
| GET | `/api/flows?source=pcap` | Saved PCAP predictions |

### Synthetic scenario records

The legacy `/api/simulation/step` endpoint creates synthetic records for API
testing only; dashboard simulation buttons now use CSV model inference instead.
It does not send attacks or capture packets. `conf=1` on synthetic records
means a known synthetic scenario label, not ML confidence.

The live traffic table, recent threats/logs and traffic/threat totals use stored
backend records. Other dashboard pages, charts, historical scores, maps and
settings widgets remain the original design previews, as the visible banner says.
Use the API for persisted policy and incident status. There is no automatic fallback
to locally generated flows if the backend disconnects.

## API

All bodies are JSON. Errors use `{"error":"message"}`. IDs are integers, timestamps
are UTC ISO 8601. Flow listing is oldest-first with a cursor, suitable for polling.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | DB health, model readiness, capture/response mode |
| GET | `/api/model` | Ordered feature names and model version |
| GET | `/api/model/evaluation` | Saved offline holdout metrics, not live accuracy |
| POST | `/api/flows` | Validate, classify and persist an extracted flow |
| GET | `/api/flows?after=0&limit=50&source=model` | Flow history; `items`, `nextCursor` |
| GET | `/api/threats?status=open` | Non-benign flows; same pagination |
| PATCH | `/api/threats/1` | `{"status":"acknowledged"}` or open/resolved |
| POST | `/api/threats/1/respond` | `{"action":"block"}`, throttle or alert; dry run |
| GET | `/api/stats` | Counts calculated from persisted records, split by source |
| GET | `/api/logs?limit=50` | Latest audit events |
| GET/PATCH | `/api/settings` | Persisted policy |
| POST | `/api/scenario` | `{"scenario":"ddos"}` |
| POST | `/api/simulation/step` | Generate one synthetic record, when enabled |
| GET | `/api/stream/packet` | Latest packet + stats; does not generate data |

Scenarios: normal, ddos, dos, portscan, bruteforce, webattack, bot.

Example PowerShell demo:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/api/settings -Method Patch -ContentType application/json -Body '{"simulationEnabled":true,"autoRespond":false}'
Invoke-RestMethod http://127.0.0.1:5000/api/scenario -Method Post -ContentType application/json -Body '{"scenario":"portscan"}'
Invoke-RestMethod http://127.0.0.1:5000/api/simulation/step -Method Post -ContentType application/json -Body '{}'
Invoke-RestMethod http://127.0.0.1:5000/api/stats
```

Settings: `simulationEnabled` (boolean), `autoRespond` (boolean),
`confidenceThreshold` (0..1). Auto-response records a dry-run block only;
it never changes the host firewall. Actual blocked and throttled counters stay zero.

Example flow body (replace features with the exact model manifest):

```json
{
  "srcIp": "192.0.2.1",
  "dstIp": "198.51.100.10",
  "srcPort": 51000,
  "dstPort": 443,
  "proto": "TCP",
  "len": 1280,
  "features": {"Destination Port": 443}
}
```

Without a model this returns **503**, never an invented prediction.
Unknown/missing features and non-finite values are rejected. Flow input does not
accept caller-supplied predictions or severity. `len` is supplied flow byte count;
no packet bytes or payload are reconstructed.

## Connect trained models

### Train from scratch

The training script trains from all CSV files in the supplied folder. Install
the ML dependencies and run (use a new output directory for every experiment):

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.venv\Scripts\python.exe tools/train.py --data 'C:\path\to\CICIDS2017\CSV' --output models\rf-v1
$env:CYBERKAVACH_MODEL_DIR = "$PWD\models\rf-v1"
.venv\Scripts\python.exe run.py
```

The script normalizes attack labels, excludes unsupported labels (reported in
evaluation.json), removes duplicate/conflicting feature rows before splitting,
and fits median imputation on training data only. It trains a binary classifier
and a six-category attack classifier, then evaluates the complete two-stage
pipeline on a held-out 20% split. It saves both fitted pipelines, the feature
manifest and actual metrics. Existing output directories are never overwritten.

By default it uses numeric flow columns excluding identifiers. To reproduce an
audited 66-feature setup, pass `--features path\to\features.json` containing the
exact list of 66 names. The report does not provide the full list, so the script
does not invent it. CSVs must share a schema and include a `Label` column, benign
flows and all six attack classes. The full dataset is loaded in memory; allow
several GB of RAM for the dataset and forests. `--trees 50` gives a smaller first run.
Forests use four workers, depth at most 24 and at least two samples per leaf to
bound resource use; adjust tree count with `--trees` and workers with `--jobs`.
This random-holdout baseline does not validate generalization to another network.
Use independent captured-traffic evaluation before treating it as a working IDS.

ML tests (requires requirements-ml.txt):

```powershell
.venv\Scripts\python.exe -m pytest -q
```

### Load existing compatible artifacts

Use the same Python/scikit-learn/dependency versions as training. The report names
Python 3.10; the local API environment currently uses Python 3.14. Create a matching
environment before loading older artifacts. Install pandas, scikit-learn and joblib
in that environment using the training project's pinned dependencies.

Set `CYBERKAVACH_MODEL_DIR` to a local directory containing:

- `manifest.json`: `{"version":"rf-v1","features":["exact feature 1","exact feature 2"]}`
- `binary.joblib`: fitted sklearn pipeline with classes `BENIGN`, `ATTACK`.
- `multiclass.joblib`: fitted pipeline with named attack labels from the report.

Both pipelines receive the same ordered raw-feature DataFrame and must include
their fitted preprocessing. If your existing classifiers expect transformed
arrays or integer labels, export compatible wrappers/pipelines first. Do not guess
the 66 feature names or refit preprocessing during inference. Stage 1 uses an
attack probability threshold of 0.5. For attacks, `conf` is stage 2 class probability;
`attackProbability` retains stage 1 output separately. Local SHAP explanations are
not implemented; global feature importance is not presented as a local explanation.

Load only trusted local artifacts. Joblib can execute code during loading; dependency
versions must match training ([scikit-learn documentation](https://scikit-learn.org/stable/model_persistence.html)).
There is no model-upload endpoint.

## Access and deployment

Default: localhost only, no login required. API rejects remote clients without an
API key and rejects browser requests from other origins. Optional bearer key:

```powershell
$env:CYBERKAVACH_API_KEY = 'replace-with-a-long-random-secret'
.venv\Scripts\python.exe run.py
```

Use **Set API key** in the dashboard; the key stays in browser session storage.
External clients send `Authorization: Bearer ...`. This is a local development
service, not a multi-user production deployment. Production needs a WSGI server,
TLS, managed secrets, user roles, rate limiting and database retention/backups.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q
```

Tests cover storage across app restarts, cursor polling, invalid inputs, access
control, incident lifecycle, simulation gating, dry-run actions and the inference
API contract. The model-route test uses an explicit fake detector, not a claim of
validation against your trained model. App setup uses Flask's
[application factory pattern](https://flask.palletsprojects.com/en/stable/patterns/appfactories/).

## Next integration work

1. Train/export binary and multiclass pipelines, including feature ordering and fitted preprocessing (the supplied training command handles this).
2. Validate the offline PCAP extractor against original training feature vectors,
   or retrain using a consistently extracted labelled corpus. Live packet capture
   is not implemented; offline replay is available.
3. Replace remaining design-preview chart/map/settings views with API integrations.
4. Add local explanations and held-out captured-traffic evaluation. The report's
   benchmark scores are historical results, not current live accuracy.
5. Add an explicitly configured firewall adapter after detection has been validated.
