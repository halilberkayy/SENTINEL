# SENTINEL — Design System Authority

## Direction Lock (Operate Mode — Anti-Slop Pass)
- **Mode:** `Operate` (Precision Security Operations Workstation)
- **Archetype:** Monochrome Charcoal + Crisp Bone CTA (editorial flat, hairline rules, zero neon/blue framework defaults)
- **Palette (Dark Default):**
  - Canvas `--bg-0: #0c0d0f` · Rail `--bg-1: #111317` · Surface `--bg-2: #16191f` · Subtle Hover `--bg-3: #1d2129`
  - Hairlines: `--border: #232730` · `--border-strong: #323846`
  - Primary Action (CTA): Crisp Bone `#eef0f3` surface with `#0c0d0f` ink (replaces generic bright-blue Bootstrap/GitHub buttons)
  - Text: `--text-1: #eef0f3` · `--text-2: #9098a6` · `--text-3: #5d6472`
  - Semantic Status (data & severity only): Critical `#e05252`, High `#d97736`, Medium `#d4a234`, Pass/Low `#3ea870`, Info `#7c8698`
- **Palette (Light Mode `[data-theme="light"]`):**
  - Canvas `#f7f7f5` · Rail `#ffffff` · Surface `#ffffff` · Hairlines `#e2e4e8` · Primary CTA `#14161a` with `#ffffff` ink
- **Typography:** `IBM Plex Sans` (UI, sentence-case labels, untracked) + `IBM Plex Mono` (CVEs, IPs, URLs, SHA-256 hashes, timestamps with `tabular-nums` — never mono as decoration on prose captions).
- **Material Language:** Editorial Flat — 1px hairline rules, unified horizontal metric strip (no Cardocalypse), divided list rows (no 3px colored left-border strips), small 5–6px radii, zero resting shadows, zero ambient gradients.
