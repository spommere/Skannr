# Skannr NextGen Plan

## Goal

Simplify Skannr's storage and history architecture while making observations from every collector queryable by time, Subject, location, and evidence. The first cross-collector correlations are exact identifier matches and time-and-location coincidence. Keep the product name `Subject` and preserve SKIR (Skannr Intelligence Report).

## Starting point

- NextGen work is on `feature/nextgen-history-sqlite` in the `~/Skannr-nextgen` Git worktree. The normal `~/Skannr` checkout remains on `main`.
- Use the existing Skannr repository. Collectors, configuration, deployment, and event contracts are shared with the current application.
- Keep one local SQLite database per Skannr instance, shared by all collectors. Do not create a database file per collector.
- Start a new database at cutover. Retain the old JSONL directory as an archive; optionally import a selected recent window if it is useful. No bidirectional rollback or dual-write requirement.

## Data model principles

1. Store each collector observation with its collector, type, observed time, source event time when available, and the original or decoded payload.
2. Keep `Subject` as the user-facing and domain term. A Subject can be a device, station, aircraft, network, or event.
3. Keep observed identifiers separate from Subject identity. Namespace by identifier type, then scope to a source only when identifier semantics require it. For example, normalize BLE addresses and BSSIDs into a shared MAC namespace for exact matching, while source-scope collector-specific event IDs. Preserve raw identifiers and evidence.
4. Record location with its meaning and provenance: receiver/observer position, device-reported position, event location, or fixed station location. Store timestamp and accuracy where available. Never present a receiver GPS fix as the exact position of a heard BLE or Wi-Fi device.
5. Preserve collector-specific fields in a JSON payload while promoting commonly queried fields into indexed columns. Add normalized columns or tables only when a concrete query needs them.
6. Query summaries over selected time ranges on demand first. Add cached/materialized summaries only after measuring a need.

## Phases

### 0. Branch and isolated workspace

Create the feature branch in the existing repository and use the `~/Skannr-nextgen` worktree so the live checkout stays on `main`. This phase is complete; the worktree is on `feature/nextgen-history-sqlite` at `11ffbe4`.

### 1. Define the storage and query contract

Document the observation, Subject, identifier, location, and correlation records. Specify time semantics, location roles, retention, and how collector-specific payloads are retained. Inventory each collector's events, cadence, stable identifiers, coordinates, and high-value fields before migrating its writer.

### 2. Build the SQLite foundation

Add schema versioning and migrations, a single-writer path, batched transactions where useful, indexes for time/collector/type/Subject/identifier queries, retention, and storage status. Put the database under runtime storage, outside Git. Keep JSONL available during development, then select SQLite for the NextGen cutover. Preserve the existing JSONL files as an archive rather than requiring them to remain a live source of truth.

Replace JSONL byte-offset checkpoints with database event IDs/cursors. Move raw observation reads behind one query/history service so collector-specific code and UI do not open storage files directly.

### 3. Migrate a representative vertical slice

Start with Wi-Fi, BLE, and GPSD. This exercises regular scans, changing identifiers, receiver-side location, and time-range history. Make collection cadence configurable; use 10–15 seconds as an initial Wi-Fi/BLE setting where hardware and scan behavior support it. Store actual timestamps and expose gaps rather than assuming a fixed cadence.

Keep passive BLE advertisements distinct from active GATT enrichment. Store values only when a collector can observe or read them; make active connections explicit and separately identified in the observation record.

### 4. Correlation A: same identifier

Implement exact matching of a namespaced identifier to a Subject. Link observations through that identifier and retain the provenance. Do not merge rotating/private BLE addresses based on guesses; represent any later identity-resolution hypotheses separately, with their evidence and confidence.

### 5. Correlation B: coincident observations

Query candidate observations by indexed time range, then compare compatible locations using their accuracy and configured time/distance criteria. Persist a correlation result that points to the source observations and records the rule, time difference, distance, and location roles used. Label it as co-occurrence; do not infer common identity from coincidence alone.

### 6. GPSD and geospatial observations

Persist a timestamped observer track with fix quality/accuracy and attach the nearest valid observer fix to observations where available. Keep observer positions separate from reported device positions and event/station locations. Apply retention to observer tracks because they reveal the Skannr operator's route.

### 7. History queries and summaries

Build a single History query interface for arbitrary date/time ranges and Subject drilldown. Offer presets for the recent windows (1 minute, 15-minute increments through 60 minutes, hourly windows through 24 hours, and 7 days) plus custom ranges such as 2 hours. Use collector-specific reducers for useful summaries over the same observations; do not materialize every preset by default.

Keep live/current observations accessible as a view over recent stored observations. Put activity, findings, longitudinal patterns, and event summaries inside History rather than separate Insights and Reports tabs. Keep SKIR as a separate product and have it consume selected History query results and evidence.

### 8. Map and temporal visualization

Build an embedded, layer-based map with time filtering, collector filters, marker expiry, detail drilldown, and tracks for sources with sequential positions. Show the position role in marker details and use distinct styling for reported, observed/heard, and event locations.

Initial layers should include mobile APRS, ADS-B aircraft, Remote ID aircraft, earthquakes, geolocated NOAA/NHC events when present, PWS stations, the GPSD receiver route, and Wi-Fi/BLE/RTL-433 receiver-side sightings when GPS is available. Plot Wi-Fi/BLE detection points along the receiver route; do not imply those are precise device positions. Keep map library assets local to the application and make tile-source behavior explicit for offline use.

### 9. Migrate remaining collectors

Move APRS-IS, RTL-433, ADS-B, Remote ID, NOAA, USGS, SWPC, PWS, LAN, and other enabled collectors to the shared observation/query path. Retain source-specific event meaning and payloads. Use shared History and map contracts without forcing unlike data into identical summaries.

### 10. Pilot and fleet rollout

Run the NextGen build on one node with an isolated runtime directory, database, configuration, and listener. The starter config is `config.example/skannr-nextgen.yaml`; copy it to `~/.config/skannr-nextgen/skannr.yaml`, review its local listener, then start it from this worktree with `PYTHONPATH=src /home/pi/Skannr/.venv/bin/python -m skannr.main --config ~/.config/skannr-nextgen/skannr.yaml`. Stop the current Skannr service first so two collector sets do not contend for the same radios. Check collector coverage, storage growth, time-range summaries, exact-ID matches, coincidence evidence, GPS alignment, map clarity, and SKIR input. Keep other nodes on the existing deployment during the pilot.

After review, the user handles commits and pushes from pi4. Peer nodes receive tracked repository changes only through `git pull --ff-only origin main` after the changes reach `main`. Deploy one peer at a time and keep each node's runtime database local.

## Existing Skannr and Kismet references

- Skannr already has BLE/Wi-Fi bundle-correlation configuration and implementation; treat it as input to the new correlation rules, not as a required storage model: `config.example/skannr.yaml`, `src/skannr/history_analysis.py`.
- GPSD currently keeps a live observer fix in memory and does not retain a general route by default: `DESIGN.md`, GPSD Location section.
- Skannr currently renders coordinate links to OpenStreetMap; it has no embedded map: `src/skannr/static/app.js`, `mapUrlForLatLon()`.
- Kismet's map uses configurable layers, age limits, and selectable position semantics (`reported`, `heard`, or `average`): [Kismet map design](https://www.kismetwireless.net/docs/dev/plugins/uiplugins_overview_map/).
- Kismet's device views support time-windowed queries: [Kismet device views](https://www.kismetwireless.net/docs/devel/webui_rest/device_views/).
- Kismet separates receiver/heard coordinates from reported coordinates. Its documentation also cautions that an average can be biased by the observation sampling pattern: [KismetDB location fields](https://kismetwireless.net/docs/dev/kismetdb/).

These Kismet patterns are design references. NextGen remains a Skannr application and does not depend on Kismet as its storage or runtime layer.

## Findings from the current Skannr code review

### Event and persistence path

- `BaseCollector.emit()` publishes a common envelope (`collector`, `type`, `severity`, `timestamp_epoch`, `data`) to the in-process event bus. `main.process_bus_event()` writes selected events, then handles live broadcast, alerts, findings, and collector status.
- The persistence interface is not yet the actual boundary for history reads. `BasePersistence.query()` accepts `since` and `until`, but the filesystem implementation leaves them unused. Main and history code directly discovers JSONL files and reads incremental byte ranges.
- Some state events are deliberately omitted from durable storage. The NextGen observation contract should define per-event persistence and sampling explicitly; SQLite alone will not make skipped or never-emitted observations available.

### Why the existing history pipeline became complex

- `WiFiBLEPostprocessor` folds five inputs (`wifi`, `wifi_monitor`, `ble`, `ble_identify`, `bt_classic`) into a materialized Device History file. It performs session tracking, vendor enrichment, low-identity grouping, and incremental JSONL checkpointing.
- `SubjectHistoryBuilder` then reads that device summary plus a second set of direct collectors (`aprsis`, `rayhunter`, `rtl433`, `adsb`, `remote_id`, `noaa`, `usgs`, `swpc`, `pws`, `lan`, and `lan_identify`). It has collector-specific builders, additional compact state files, and then maps the results into a common Subject list.
- `HistoryAnalyzer` consumes the materialized summary for Insights. `ReportsBuilder` contains separate collector-specific report routines over the same summary, with alert and Insight enrichment. `main.py` orchestrates cached loads, JSONL checkpoint checks, refresh stages, and stale-cache repair.
- This confirms that a SQLite writer alone would preserve the current complexity. The redesign should make observations queryable directly, keep collector semantics in small adapters/reducers, and remove the two-stage Device History to Subject History materialization where queries can replace it.

### Existing correlation is narrower than the planned correlations

The current `bundle_correlation` rule is specific to BLE/Wi-Fi device groups. It reconstructs sessions, compares arrival and departure times within a default 300-second margin, requires repeated co-occurrences, excludes locally administered MAC addresses, and emits device bundles. It does not correlate geographic positions, and it is not an exact shared-identifier join. Preserve it as a separately named co-movement hypothesis if useful; implement exact-ID and basic coincidence as clearer evidence records with their own definitions.

### Collection cadence and observation coverage

- BLE is already configured for 15-second scan windows. Its normal event path emits `device_seen` once and `device_updated` when displayed fields change; it does not emit a durable sighting for every scan window. It records RSSI, name, manufacturer summary/data, service UUIDs, and selected decoded fields. If History needs a time series or GPS wardriving path, add a bounded per-window sighting observation rather than relying on state-change events.
- Managed Wi-Fi scanning defaults to 30 seconds and emits an AP observation for each scan result. Wi-Fi Monitor is a continuous packet listener that emits selected event types. Treat their rates and retention separately; a single global “scan interval” does not describe both.
- At the initial code review, passive BLE scanning made no GATT connection, and the separate, user-requested BLE Identify path read selected Device Information Service characteristics but not Battery Level. The implementation now also attempts the standard Battery Level characteristic only during explicit Identify and records the acquisition method.
- GPSD keeps the latest valid fix in process memory. Its current optional observer samples are bounded and tied to Remote ID history; ordinary Wi-Fi/BLE sightings do not currently receive a general persisted receiver track. NextGen needs timestamped GPS fixes plus a policy for attaching the closest valid fix to each geo-capable observation.

### Geospatial sources and map scope

Current code already carries different kinds of position: APRS-reported station movement; ADS-B aircraft positions and observer distance; Remote ID aircraft-reported positions; earthquake event coordinates; NOAA product coordinates where supplied; PWS station coordinates; and the GPSD receiver fix. Keep these roles distinct. For Wi-Fi, BLE, and RTL-433, a GPS point normally means “Skannr heard this here,” not “the transmitter is at this exact coordinate.”

The current browser formats coordinates and opens OpenStreetMap in another tab; there is no embedded map layer or general location history. Kismet’s useful design patterns are its time-windowed device views and map layers with age filters and explicit reported/heard/average position choices. Its database also distinguishes device-reported positions from receiver locations and documents the sampling bias in a simple average. Borrow those distinctions and map behavior, not Kismet's schema or daemon.

### Revised implementation emphasis

The first working slice should preserve periodic BLE sightings, managed Wi-Fi scan observations, and GPSD receiver positions in SQLite, then query those rows for Subject history, exact-ID matches, and time-and-distance coincidence. It should include enough recorded provenance to explain every match. The existing BLE/Wi-Fi bundles can then be compared against this clearer observation-level model instead of being treated as the general correlation system.

## Refresh cadence and freshness

Current Skannr has two related background intervals: `derived_refresh_interval_min` defaults to 15 minutes and drives both the server's full derived-view rebuild and browser polling; `device_history_update_interval_sec` defaults to 60 seconds for the separate Wi-Fi/BLE compact-history worker. These are materialization schedules, not collector scan intervals.

For NextGen, persist each configured observation as it arrives and query SQLite when the user opens History or changes its time range. A committed row can be included immediately; there should be no wait for a 15-minute materialization cycle. Keep SSE for live collector events. Do not rebuild every preset window on a timer.

If an open History view needs automatic summary updates, start with a 60-second refresh and make the interval configurable. Use a shorter 15-second refresh only for an explicitly live view if indexed queries stay responsive on the target Pi. Benchmark the busiest expected collector mix and the longest supported time window before promising an interval; use query indexes and query-plan inspection to address slow paths before adding more materialized summaries. SQLite WAL supports concurrent readers and a writer, but still allows only one writer at a time, so keep event writes on one serialized path and avoid long write transactions.

The performance target is freshness from committed observations, with query latency rather than a fixed rebuild schedule deciding how often the UI can refresh. Keep SKIR generation separate from ordinary History refreshes.

## Backend refresh and UI responsibility

NextGen keeps the current division of responsibility: the backend reads/writes SQLite, builds the History response, and serves it through the application API; the browser renders that response and never connects to SQLite directly. SQLite changes the backend's data access and aggregation path, not the frontend/backend boundary.

Ingest observations into SQLite as they arrive. In the first UI slice, the backend computes compact History responses when requested; the browser refreshes the selected range at most once per minute while the History tab is visible. There is no scheduled projection rebuild or materialized summary cache yet. This keeps ingestion, SQL query cost, and browser refresh cadence separate. Add backend caching only if profiling shows the bounded queries need it. The live event stream remains immediate; the one-minute History refresh can show up to four 15-second BLE samples per minute when a device is seen in each scan window. Missing a sample is a coverage gap, not proof the device was absent or lost.

## BLE sighting samples

Passive BLE Scan remains passive. The existing 15-second scan cycle is the sampling opportunity; add one `device_sighting` observation per device per completed scan window with the observation time, RSSI, available advertisement fields, and an appropriately fresh observer GPS fix when enabled. Do not connect over GATT in this background path. Keep BLE Identify as an explicit user-requested operation, and extend its selected characteristics to Battery Level only through that operation when the device exposes the service.

These per-window samples provide the basis for one-minute presence/signal summaries, movement along the receiver's GPS path, and time/distance coincidence queries. Preserve scan-window coverage and distinguish no result from a failed or skipped scan.

## UI read model and API boundary

The UI must not query SQLite or receive unbounded raw observation tables. Add a backend History service between storage and Flask routes:

```text
collectors -> SQLite observations -> History query/reducer service
          -> compact History response (Python object serialized as JSON)
          -> Flask API/SSE -> browser UI
```

The History service uses SQL filters, joins, and time buckets to return compact list rows and summaries for a selected window. Subject detail requests return a bounded, paginated set of source observations and correlation evidence for that Subject and range. The UI requests overview, time-window, map-layer, and detail projections through the backend API; it does not know SQL table names or read raw collector storage.

No intermediate file is required. A normal request can query SQLite and serialize the bounded result as JSON. If measurement shows repeated queries need caching, keep that cache as a backend-managed in-memory result or a small SQLite read-model/cache table keyed by query/window and data version. Do not restore multiple per-view JSON files as independent sources of truth. SQLite views may hold reusable SELECT definitions; scheduled snapshots require explicit backend-managed cache rows.

## On-demand Subject detail and source evidence

Compact History rows should include fields needed for ordinary drilldown when practical, such as names, latest signal, sample counts, observed services, and a summarized route. When the operator opens a MAC/device detail and the current response lacks the requested fields, the UI requests a backend Subject-detail endpoint. The backend resolves a namespaced identifier to its Subject, then returns only the relevant time-bounded observations, with pagination for large histories. A separate raw-evidence request may expose retained source payloads when the operator asks for them.

This is still not direct UI access to raw database tables: SQLite selection and shaping remain server-side. Do not use a bare MAC as a global identity key; scope it by identifier type and observation source, and use the Subject/identifier links so Wi-Fi and BLE MAC observations remain distinguishable unless evidence links them.

## Initial implementation progress

The NextGen branch now has an optional SQLite persistence backend with schema migrations, WAL, indexed event time/collector/type, event IDs for future cursors, time-range query support, and SQLite retention settings. Schema v2 adds normalized exact-identifier evidence and role-preserving location rows in the same transaction as each event; a v1 database backfills those indexes during migration. SQLite defaults to eight days for BLE, Wi-Fi, Wi-Fi Monitor, and LAN to support a seven-day query window with refresh margin.

The read-only History service exposes compact Subject, activity, and collector/event-type summaries, plus bounded Subject/event evidence, map points, exact-identifier matches, and time/location coincidence candidates. The browser gets summary rows from `/history/v2/activity` and `/history/v2/summary`; it requests source event payloads only after an explicit evidence click. Exact-identifier correlation joins equal normalized identifiers across collectors, including related identifiers such as a Remote ID transmitter MAC, and leaves them as separate evidence-linked Subjects. Coincidence compares positions from different collectors, returns both location roles and nominal distance, and uses reported accuracy as approximate radial uncertainty when both points have it. The defaults are 250 metres and 120 seconds. Query limits are capped. These are query-time candidate results; persisted correlation records remain future work.

For SQLite only, BLE now emits a separate history sample per discovered device per successful scan window. The event contains available RSSI, advertisement manufacturer/service data, and transmit power; it does not trigger live UI broadcast, alerts, or findings. The existing 15-second scan interval supplies the sample cadence. Passive scanning makes no GATT connections. Explicit Identify reads the optional standard Battery Level characteristic, labels the result as an explicit GATT operation, and displays the percentage in the Identify results and Bluetooth Subject detail.

When GPSD observer-track storage is explicitly enabled, SQLite stores a timestamped GPS fix every 15 seconds by default and adds a fresh observer coordinate/accuracy/time to local BLE, Wi-Fi, Wi-Fi Monitor, Bluetooth Classic, RTL-433, LAN, Remote ID, and ADS-B event payloads at persistence time. The browser event payload stays coordinate-free. The GPS track appears as observer-role map points, and event locations preserve observer and reported positions separately. This reuses the existing `collectors.gpsd.store_observer_track` privacy switch; it remains off by default.

The frontend refactor has been rolled back to the original Skannr interface, including Insights, Reports, Subject History, collector tabs, source filters, hyperlinks, and detail actions. SQLite schema, persistence, query, correlation, GPSD, BLE, and SKIR backend work remains in this feature branch. The new `/history/v2/*` endpoints are not wired into the browser. SQLite event-history reads now feed the existing materializers through database cursors; materialized summaries and small runtime state documents are stored in SQLite, preserving the existing derived-view API responses. Periodic refresh and hourly snapshot backfill run in SQLite mode. The original UI remains unchanged; UI consolidation and map redesign stay later, separately reviewed work.

### Legacy data import status (2026-12-04)

The resumable importer is `src/skannr/persistence/legacy_import.py`. It imported all 143 JSONL files under the old `/home/pi/Skannr/runtime/logs` tree into `/home/pi/.config/skannr-nextgen/runtime/skannr.sqlite3`: 771,465 events, zero skipped. It also imported the subject annotations, 18 SKIR archives, and 172 hourly snapshots. The newer NextGen alert state and current-hour snapshot were kept. The old JSONL files were not modified. Derived history/analysis/report caches were not copied because their checkpoints reference JSONL offsets; they rebuild from the imported SQLite events on the next NextGen refresh. A pre-import database backup is stored beside the NextGen database.

The shipped/default backend remains filesystem JSONL for the current service. Use the isolated NextGen configuration example for the SQLite pilot; SQLite selection redirects collector writes and history/state reads to the database. The current deployment and its runtime configuration remain untouched by this feature worktree.
