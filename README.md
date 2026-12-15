<div align="center">

# ZIPCODE

### Pure `#000000` & `#FFFFFF` Codebase Packetizer · iOS & macOS Precision

**Source · Data · Notebooks · Prompts → LLM-Ready Packets (`#000000` / `#FFFFFF`)**

[![Version](https://img.shields.io/badge/version-v6.5.0--aether-000000?style=for-the-badge&labelColor=FFFFFF&color=000000)](#)
[![Author](https://img.shields.io/badge/author-adnaanzshah-000000?style=for-the-badge&labelColor=FFFFFF&color=000000)](https://github.com/adnaanzshah)
[![Language](https://img.shields.io/badge/runtime-Python-000000?style=for-the-badge&labelColor=FFFFFF&color=000000)](#)
[![Palette](https://img.shields.io/badge/palette-%23000000%20%2F%20%23FFFFFF-000000?style=for-the-badge&labelColor=FFFFFF&color=000000)](#)

`C:\SandBox\Projects\Code Compressor  - Zip Code`  
`https://github.com/adnaanzshah/Code-Compressor---Zip-Code.git`

</div>

---

## Identity & Quick Control

> **Designed like a native macOS utility & iOS control surface:** high-contrast `#000000` ink on `#FFFFFF` glass, crisp hairline dividers, zero visual clutter, deterministic round-trip safety, and instant CLI actions.

| Control | Value |
| :--- | :--- |
| **Author** | Adnaan Shah (`adnaan.shah.dev@gmail.com`) |
| **GitHub** | `https://github.com/adnaanzshah` |
| **LinkedIn** | `https://www.linkedin.com/in/adnaanzshah` |
| **Repository** | `https://github.com/adnaanzshah/Code-Compressor---Zip-Code.git` |
| **Local Workspace** | `C:\SandBox\Projects\Code Compressor  - Zip Code` |

---

## Why ZipCode Feels Native & Faster

Many packers dump raw files blindly or force you to juggle flags before summarizing data or pacing multi-packet context. **ZipCode** treats context engineering like a fluid iOS/macOS workflow:

- **Adaptive Auto-Skeleton (`#000000` Focus):** Single files exceeding `--auto-skeleton-chars` (default `60,000` characters) automatically extract structural signatures and line numbers instead of flooding packets with massive raw bodies (`0` disables auto-skeleton).
- **Fluid Multi-Packet Pacing (`HOLD` → `~PKT_END`):** Splits codebases into numbered packets within line and character budgets (`350` usable / `400` max lines with `50` lines reserved for prompts) and terminates the stream with `~PKT_END`.
- **Automatic Backup & Log Rotation:** Clears old backup packets, moves prior packets into `outputs/backup/`, and rotates `outputs/zipcode.log` before writing fresh output.
- **Round-Trip Restore & Patching:** Restores packed files back to disk via `--decompress` or applies `~F:<path>...~E` blocks returned by an LLM onto target files via `--apply-response` (supports `--dry-run`).
- **Workspace & Text Utilities:** Includes `--fresh` workspace resets plus standalone text/prompt compression (`--init-prompt-file`, `--compress-text`, `--decompress-text`).

---

## Fluid Compression Pipeline

```text
[ Source & Text Files ]
          │
          ▼
 ┌────────────────────────────────────────────────────────┐
 │ 1. Filter & Guard                                      │
 │    Walk --folder · Skip build/cache/binary · Guard     │
 └───────────────────────────┬────────────────────────────┘
                             │
                             ▼
 ┌────────────────────────────────────────────────────────┐
 │ 2. Transform & Skeletonize                             │
 │    Strip comments · Smart data summary · Auto-skeleton │
 └───────────────────────────┬────────────────────────────┘
                             │
                             ▼
 ┌────────────────────────────────────────────────────────┐
 │ 3. Hybrid Line & Indentation Pack                     │
 │    Collapse blanks · Encode indent & escapes · Join ~  │
 └───────────────────────────┬────────────────────────────┘
                             │
                             ▼
 ┌────────────────────────────────────────────────────────┐
 │ 4. Packetize, Rotate & Manifest                        │
 │    Budget lines/chars · ~PKT_END · Rotate backup/log  │
 └───────────────────────────┬────────────────────────────┘
                             │
                             ▼
 [ outputs/packets/ + .zipcode_manifest.json ]
```

---

## Token Savings & Telemetry

ZipCode estimates tokens via `tiktoken` when available, falling back to `max(1, (chars + 3) // 4)`:

- **Line & Indentation Compaction:** Collapsing blank lines, compacting indentation, and joining packed segments with `~` cuts line counts by **`86.3%` to `99.5%`** across recorded runs.
- **Auto-Skeletonization for Large Files:** Extracting signatures on oversized files slashes token volume when full-body line expansion is unnecessary.
- **Fewer Continuation Prompts:** Grouping content into budgeted packets avoids repeating manual file headers and `"continued"` prompts.

### Recorded Telemetry

| Version | Target / Command | Original Lines | Compressed Lines | Line Reduction | Manual File-by-File Est. | ZipCode Packet Tokens | Tokens Saved | Efficiency Gain |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `v5.2.0` | `.\Islamify` | `12,069` | `130` | `98.9%` | `~109,226` (40 files, +21 cont.) | `~89,766` (2 pastes) | `~19,460` | `17.8%` |
| `v5.2.0` | `.\islamify-studio\` | `271` | `37` | `86.3%` | `~2,333` (9 files, +0 cont.) | `~3,252` (2 pastes) | `~0` | `-39.4%` |
| `v5.2.0` | `.\islamify-reflections\` | `274` | `37` | `86.5%` | `~2,380` (9 files, +0 cont.) | `~3,341` (2 pastes) | `~0` | `-40.4%` |
| `v5.2.0` | `.\IslamifyLab\` (run 1) | `12,348` | `142` | `98.9%` | `~112,509` (44 files, +21 cont.) | `~92,714` (2 pastes) | `~19,795` | `17.6%` |
| `v5.2.0` | `.\IslamifyLab\` (run 2) | `12,420` | `142` | `98.9%` | `~113,162` (44 files, +21 cont.) | `~93,361` (2 pastes) | `~19,801` | `17.5%` |
| `v6.3.0-apex` | `--self` (2,632 lines) | `2,632` | `82` | `96.9%` | `~22,721` (1 file, +7 cont.) | `~19,673` (4 pastes) | `~3,048` | `13.4%` |
| `v6.4.0-dominion` | `--self` (2,896 lines) | `2,896` | `90` | `96.9%` | `~25,507` (1 file, +8 cont.) | `~21,931` (4 pastes) | `~3,576` | `14.0%` |
| `v6.5.0-aether` | `--self` (3,008 lines, auto-skeleton) | `3,008` | `16` | `99.5%` | `~26,501` (1 file, +8 cont.) | `~1,277` (1 paste) | `~25,224` | `95.2%` |

---

## Command Dock

Run from `C:\SandBox\Projects\Code Compressor  - Zip Code`:

```powershell
# Reset workspace folders cleanly
python .\zipcode.py --fresh

# Pack current project including zipcode.py itself
python .\zipcode.py --self

# Pack another project folder
python .\zipcode.py --folder 'C:\SandBox\Projects\Islamify'

# Decompress packets back to files
python .\zipcode.py --decompress --input '.\outputs\packets' --output '.\outputs\codebase_restored'

# Apply ~F:<path>...~E updates from an LLM reply
python .\zipcode.py --apply-response --input '.\inputs\text_drafts\llm_response.txt' --folder . --dry-run
python .\zipcode.py --apply-response --input '.\inputs\text_drafts\llm_response.txt' --folder .

# Standalone text compression, help, and author info
python .\zipcode.py --init-prompt-file
python .\zipcode.py --compress-text
python .\zipcode.py --decompress-text
python .\zipcode.py help
python .\zipcode.py --author
```

---

## Security, Safety & Workspace Layout

- **Protected Path Guard (`is_protected_system_path`):** Blocks implicit workspace resets or unexplicit folder fallbacks on filesystem roots and OS system directories (`C:\Windows`, `/etc`, `/usr`, `/home`, etc.).
- **Secret Detection (`scan_secrets`):** Flags sensitive filenames (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`, `*secrets*.json`, etc.), API/auth token patterns, private key headers, and high-entropy strings (`shannon_entropy >= 4.6`). Use `--block-secrets` to exclude flagged files.
- **Path Traversal Protection:** `decode_packet_sources()` and `apply_llm_response_to_project()` verify target paths stay inside the destination root (`is_relative_to`) and back up overwritten files under `outputs/<backup_dir>/applied_<timestamp>/`.
- **Workspace Folders & Files:** `inputs/codebase_packets/`, `inputs/text_drafts/prompt_draft.txt`, `outputs/packets/`, `outputs/<backup_dir>/`, `outputs/text_compressed/`, `outputs/codebase_restored/`, `outputs/text_restored/`, `outputs/zipcode.log`, `.zipcode_manifest.json`, and `.zipcode_session.json`.