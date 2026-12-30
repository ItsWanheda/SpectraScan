# Advanced Filtering & Investigation Views — Early Delivery

**Requested milestone label:** K18 — Advanced Filtering & Investigation Views  
**Canonical roadmap mapping:** Early delivery of part of K34 — UI Advanced Features  
**Status:** Implementation committed; regression validation pending.

The canonical K1–K38 roadmap currently defines K18 as Three.js Engine and K34 as UI Advanced Features. This work implements the requested advanced-filtering scope without changing those canonical milestone definitions or claiming K18's Three.js engine scope is complete.

## Filter engine

- Added a deterministic, local filter engine with AND/OR combination across conditions within each record category. Asset scope also constrains linked services, findings and relationships, so related records cannot bypass an active asset filter.
- Supported categories and fields:
  - **Assets:** hostname, IP/identity, OS, asset type, evidence classification and explicitly reported status.
  - **Services:** port, protocol, service name, state and supplied exposure/state field.
  - **Security findings:** severity, finding type, confidence and evidence presence.
  - **Relationships:** relationship type, explicitly supplied direction and evidence classification.
- Supported operators: contains, does not contain, is, is not, numeric equals, greater than, less than, has a value and is missing.
- Unknown or unavailable fields do not match positive comparisons. Missing values are not inferred. Relationship direction is not invented when the topology schema does not supply it.
- Confidence values in the normalized 0–1 range are displayed to the filter engine as percentages; values already above 1 are treated as percentage values.

## Investigation UI

- Added a compact, collapsed-by-default advanced-filter builder to the inventory sidebar so it does not displace the main inventory until opened.
- Added removable condition chips and a live summary of matching, excluded and total assets, relationships, services and findings.
- Added clear-all, saved preset selection, apply, rename and delete actions.
- Presets are stored locally in browser storage when available; if storage is unavailable, the current session still supports the preset in memory and reports the limitation.
- Preset input is bounded to 50 saved presets and 20 active conditions per filter. Stored presets are validated before use.

## Integration

- Inventory and 3D relationship rendering honor the active asset and relationship conditions.
- Security findings and linked service exposure records honor their corresponding conditions.
- Dashboard metrics, priority findings and evidence activity reflect the active investigation scope and retain matching/total counts.
- K17 global search combines its query with the active advanced filters.
- Live discovery/traffic updates and historical snapshot changes refresh filter summaries against the current dataset.
- Existing basic filters remain available and combine with the advanced filter scope.

## Evidence and offline boundaries

- Filters only inspect fields already present in the loaded workbench records. They do not enrich data, probe hosts, or infer missing status, operating system, exposure or relationship direction.
- Evidence classifications and provenance remain unchanged.
- Saved presets stay in the browser; no server endpoint, network call, external asset, frontend dependency or framework was introduced.
- The generated HTML remains a deterministic, self-contained offline workbench.

## Validation

Added Chromium coverage for asset filtering, AND/OR behavior, security finding filtering, service filtering, dashboard integration, preset save/apply/rename/delete and K17 search integration. Frontend architecture tests verify the additional manifest module and deterministic bundle assembly. Linux and Windows regression/browser gates must pass before this implementation is considered validated.
