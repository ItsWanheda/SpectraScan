# K13 — UI Design Foundation

Status: implementation delivered; CI evidence and closure are recorded in the K13 roadmap entry.

This foundation applies to the self-contained, offline 3D topology investigation workbench rendered by `modules/topology/viewer.py`. It adds no framework, external assets, fonts, or runtime dependencies.

## Design principles

- **Dense, inspectable workspace:** dark neutral surfaces, restrained accents, compact type and consistent spacing.
- **Semantic before decorative:** tokens distinguish entity type, risk, focus and evidence state.
- **Evidence is not confidence:** the UI never implies stronger verification than the input data supports.
- **Accessible interaction:** visible keyboard focus, reduced-motion support, forced-colors fallback, and readable labels alongside state color.

## Token contract

The CSS custom properties under `:root` are canonical. Existing short aliases (`--bg`, `--panel`, `--text`, `--cyan`, etc.) remain as compatibility aliases while existing component rules migrate.

| Token family | Representative tokens | Purpose |
|---|---|---|
| Surfaces | `--ss-color-canvas`, `--ss-color-surface`, `--ss-color-surface-raised`, `--ss-color-surface-inset` | Page, panel, raised and input surfaces |
| Text and borders | `--ss-color-text`, `--ss-color-text-muted`, `--ss-color-border`, `--ss-color-border-strong` | Readability and hierarchy |
| Accents and risk | `--ss-color-accent`, `--ss-color-accent-blue`, `--ss-color-risk-critical`, `--ss-color-risk-medium` | Focus, navigation and severity |
| Entity palette | `--ss-color-host`, `--ss-color-device`, `--ss-color-service`, `--ss-color-finding` | 3D entity colors, also consumed by canvas rendering |
| Evidence states | `--ss-evidence-observed`, `--ss-evidence-validated`, `--ss-evidence-inferred`, `--ss-evidence-historical`, `--ss-evidence-unidentified` | Evidence/provenance presentation |
| Typography | `--ss-font-sans`, `--ss-font-mono`, `--ss-type-caption`, `--ss-type-body`, `--ss-type-heading` | Font stacks and type scale |
| Spacing and shape | `--ss-space-1` through `--ss-space-9`, `--ss-radius-control`, `--ss-radius-card`, `--ss-radius-panel` | Reusable spacing and component geometry |
| Interaction | `--ss-focus-ring`, `--ss-motion-fast`, `--ss-motion-normal`, `--ss-shadow-panel` | Focus, motion and elevation |

The default type stack is system-first with Inter as an optional installed font; the workbench does not download fonts. The mono stack is reserved for identifiers and preformatted evidence. Spacing is 2/4/6/8/12/16/20/24/32 px. Base body size remains 13 px to preserve the investigation workspace's information density.

## Evidence-state visual language

| State | Visual treatment | Interpretation |
|---|---|---|
| Observed | Green, solid outline and round marker | The source data carries an observation record. |
| Validated | Blue, double outline and diamond marker | Reserved for an explicit validation result from a future data contract; not currently accepted as a topology classification. |
| Inferred | Amber, dashed outline and diamond marker | A hypothesis or derived relationship; not an observation. |
| Historical | Muted neutral, dotted outline and hollow marker | A record belongs to an earlier snapshot or temporal comparison. |
| Unidentified | Neutral, dotted outline and hollow square marker | Entity identity/type is unresolved. |

The current topology model accepts node classifications `observed`, `inferred`, and `unidentified`, and edge classifications `observed` and `inferred`. K13 does not extend those data contracts or relabel records. The `validated` treatment is a reserved presentation token only; code must not assign it unless a future schema and producing subsystem explicitly provide that state. Historical is temporal context, not a confidence level. The neutral `current` badge marks the newest loaded snapshot and is not an evidence classification. A removed item means it was absent from a newer observation, not that it was deleted or offline.

Color is never the only state cue: badges retain readable text and pair state color with distinct border/marker shapes. Canvas entity/evidence colors resolve from the same CSS token source used by HTML components.

## Component and interaction rules

- Controls share a common radius, visible focus ring, and short interaction transition.
- Panels and cards use the spacing scale and consistent surface/border tokens.
- Evidence records retain source, method, and timestamp as separately readable content.
- Status badges use the evidence-state mapping above. Severity is a separate risk vocabulary.
- Motion respects `prefers-reduced-motion`; forced-colors mode restores system-driven contrast and focus.
- The viewer remains self-contained and offline, without external CSS, JavaScript, icon, or font requests.

## Validation contract

K13 tests assert token availability, presentation semantics, temporal badges, and that the reserved `validated` state remains rejected by the current topology validator. Browser tests inspect computed tokens and distinct badge treatments in Chromium. Existing topology/CLI input contracts are unchanged.
