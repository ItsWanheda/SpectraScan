# K35 — Performance Optimization

## Large inventory rendering

- Replaces repeated full-inventory DOM construction with a filter-keyed cache of sorted visible groups.
- Renders at most 180 inventory entities initially and adds an accessible “Show next 180” control.
- Reuses grouped results when selection changes without changing filters; advanced-filter revision and base filters invalidate the cache.
- For more than 4,000 visible entities, sorting is dispatched to a data-only Blob Web Worker where browser policy permits. Worker creation, communication or runtime failure falls back to deterministic synchronous sorting. No external script or network request is required.

## Runtime resource monitor

The bookmarkable #performance route samples browser animation-frame callback intervals only while open. It reports bounded p50/p95 intervals, entity/relationship counts, renderer state, worker mode and optional browser hardware/memory hints.

The frame callback interval is not WebGL/GPU frame time and the optional JavaScript heap property is not total process memory. The 16.7 ms and 33.3 ms values are observation thresholds, not pass/fail benchmarks.

## Bounds and fallback

- 180 rendered inventory entities per page.
- 4,000-entity worker-sort threshold.
- 180-sample rolling frame interval window.
- Unsupported Worker APIs and restrictive browser policies retain a synchronous path.
- Worker and animation-frame resources are disposed with the workbench lifecycle.
