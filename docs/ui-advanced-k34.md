# K34 — UI Advanced Features

## Saved views

- Store up to 50 named views locally.
- Each view captures search, base filters, advanced filter conditions and logic, relationship category, layout and selected stable entity ID.
- Applying a view restores UI state only; it never loads or alters a source snapshot. A selected entity is restored only when its ID exists in the active topology.
- View schema and conditions are validated before use.

## Workspace preferences

- Standard or high-contrast token settings.
- Comfortable or compact inventory density.
- Focus mode for temporarily de-emphasizing surrounding panels.
- Optional reduced motion, in addition to the operating-system preference.
- Preferences are local to the current browser profile.

## Keyboard accessibility

- Ctrl/Command+K opens the existing command palette.
- / focuses inventory search when focus is not inside an editable control.
- R resets camera; F toggles fullscreen.
- Alt+1 through Alt+8 navigate the main workspaces and settings.
- ? opens the keyboard reference and focuses its heading region.
- Focus indicators, semantic controls and native keyboard operation are retained.

## Limits and boundaries

Saved view schema: spectrascan-saved-views/1.0.0; maximum 50 views, 20 conditions per view, 500 characters per condition value and 80 characters per name. Data is local browser storage only.
