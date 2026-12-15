# ZipCode (`v6.5.0-aether`)

**ZipCode** is a Python codebase and text packetizer built by **Adnaan Shah** (`adnaanzshah`) that compresses source files, data files, notebooks, and text prompts into LLM-ready packets (`packet_01.txt`, `packet_02.txt`, ...) with backup rotation, SHA-256 manifest tracking, auto-skeletonization for large files, lossless decompression (`--decompress`), and round-trip LLM response patching (`--apply-response`).

- **Author:** Adnaan Shah (`adnaan.shah.dev@gmail.com`)
- **GitHub:** `https://github.com/adnaanzshah`
- **LinkedIn:** `https://www.linkedin.com/in/adnaanzshah`
- **Repository:** `https://github.com/adnaanzshah/Code-Compressor---Zip-Code.git`
- **Project Directory:** `C:\SandBox\Projects\Code Compressor  - Zip Code`

---

## Why ZipCode Works Better

Many repository packers dump raw files or require manual flags before summarizing data or framing prompts. **ZipCode** combines intelligent preprocessing, lossless line packing, multi-packet flow control, and workspace automation out of the box:

- **Adaptive Auto-Skeleton on Oversized Files:** Single files exceeding `--auto-skeleton-chars` (default `60,000` characters) automatically extract structural signatures and line numbers rather than dumping huge raw file bodies (`0` disables auto-skeleton).
- **Structured Multi-Packet Pacing (`HOLD` to `~PKT_END`):** Splits codebases into numbered packets within line and character budgets (`350` usable / `400` max lines with `50` lines reserved for prompts) and marks the final packet with `~PKT_END`.
- **Automatic Backup & Log Rotation:** Clears old backup packets, archives previous packets into `outputs/backup/`, and rotates `outputs/zipcode.log` on each run.
- **Full Round-Trip Loop:** Restores packed files with `--decompress` or applies `~F:<path>...~E` updates returned by an LLM onto project files with `--apply-response` (including `--dry-run`).
- **Workspace & Text Utilities:** Supports `--fresh` workspace resets plus standalone text/prompt compression (`--init-prompt-file`, `--compress-text`, `--decompress-text`).

---

## How Compression Happens

1. **File Filtering & Collection:** Walks `--folder`, skips build/cache/dependency directories and binary files, respects ignore rules and size limits, and records original line counts.
2. **Transformation & Skeletonization:** Strips comments where supported, summarizes smart data formats where enabled, and extracts structural signatures with line numbers when a file exceeds the auto-skeleton threshold.
3. **Hybrid Line & Indentation Packing:** Collapses blank lines, encodes indentation levels and escaped codec tokens, packs lines into packet bodies, rotates backups/logs, and writes `.zipcode_manifest.json`.

---

## How Tokens Are Saved & Measured

ZipCode estimates tokens using `tiktoken` when available (with a character fallback `max(1, (chars + 3) // 4)`):

- **Line & Indentation Compaction:** Joining lines with `~`, collapsing blank lines, and compacting indentation reduces total output lines (`86.3%` to `99.5%` across recorded runs).
- **Auto-Skeletonization for Large Files:** Extracting signatures on large files cuts token counts sharply when full-body line expansion is not needed.
- **Fewer Continuation Prompts:** Grouping files into budgeted packets reduces repeated manual file headers and `"continued"` prompts.

### Recorded Run Results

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

## Usage & CLI Reference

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