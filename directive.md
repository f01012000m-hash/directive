# MASTER BASH, PYTHON & AI RESEARCH DIRECTIVE (RFC 2119 / RFC 8174 COMPLIANT)
A complete, end-to-end engineering, AI-auditing, and AI-truthfulness specification covering clean-code principles, Three-Layer Architecture, top-20 design/runtime/bug checklists, full working starter code, terminal setup commands, pre-flight verification, mandatory online AI research rules, global AI honesty/anti-hallucination standards, the Two-Pass Zero-Defect Audit Gate with mandatory user approval (`APPLY`), and the Final Execution Gate (`**CONFIRM**`).

================================================================================
0. SPECIFICATION STANDARD: RFC 2119 & RFC 8174 (BCP 14)
================================================================================
The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in IETF **RFC 2119** and clarified by **RFC 8174** (collectively **BCP 14**) when, and only when, they appear in ALL CAPITALS and **BOLD** as shown here.

### Keyword Definitions
- **MUST** / **REQUIRED** / **SHALL**: An absolute requirement of the specification. Zero exceptions are allowed.
- **MUST NOT** / **SHALL NOT**: An absolute prohibition of the specification. Strictly forbidden under all circumstances.
- **SHOULD** / **RECOMMENDED**: A strong default best practice. Valid reasons **MUST** exist and be weighed before choosing a different approach.
- **SHOULD NOT** / **NOT RECOMMENDED**: A strong warning against a practice. Only use if the trade-offs are fully understood and justified.
- **MAY** / **OPTIONAL**: Truly optional. Implementations **MAY** include or omit this item freely without breaking compliance.
*(Note: Per RFC 8174, lowercase occurrences such as "must" or "should" carry only their normal, everyday English meaning.)*

### Why Engineers Use RFC 2119 / RFC 8174 in Scripting & AI Prompts
1. **Eliminates Ambiguity:** Casual English blurs the line between a "helpful tip" and a "critical safety rule." All-caps keywords make compliance binary (pass or fail).
2. **Prevents AI Corner-Cutting:** Large Language Models treat bold, all-caps **MUST** and **MUST NOT** directives as hard constraints rather than soft suggestions, drastically reducing skipped steps, silent error swallowing, and hallucinated citations.
3. **Standardizes Code Reviews:** Teams and automated AI auditors can verify whether a script passes or fails every **MUST** and **MUST NOT** rule objectively.

================================================================================
1. CORE PHILOSOPHY: SIMPLE ON THE OUTSIDE, POWERFUL ON THE INSIDE
================================================================================
- **Separate "What" from "How":**
  - The main script (`run.py`) **MUST** read like a plain-English recipe or checklist.
  - Technical plumbing (`subprocess`, `try/except`, retries, locks, atomic saves) **MUST** be hidden inside isolated helper modules (`tools/runner.py`).
- **Division of Responsibilities:**
  - **Bash (10–50 lines):** **SHOULD** be used strictly as a front-door launcher to check installed binaries (`command -v`), activate virtual environments (`.venv`), set `PATH`, and chain quick Unix tools (`grep`, `find`, `rsync`, `tar`). Bash **MUST NOT** be used for complex JSON/CSV parsing or deeply nested logic.
  - **Python (Core Logic & Orchestration):** **MUST** be used for complex decisions, data structures (JSON/CSV), APIs, CLI flags (`argparse`), and structured error handling.

================================================================================
2. THE THREE-LAYER ARCHITECTURE (RECOMMENDED PROJECT STRUCTURE)
================================================================================
Projects **SHOULD** follow this exact folder layout:

clean_automation/
├── start.sh                 # Layer 1: Bash Launcher (10–30 lines; checks tools & starts Python)
├── run.py                   # Layer 2: Python Orchestrator (Plain-English workflow checklist)
├── config.py                # Centralized Settings (All paths, URLs, and toggles in UPPERCASE)
└── tools/                   # Layer 3: The Engine Room (Hidden complexity & workers)
    ├── __init__.py          # Makes the folder an importable Python package
    ├── runner.py            # Safe `subprocess` wrappers, timeouts, and atomic file writers
    ├── worker_a.py          # Python worker module (imported directly via `import`)
    └── archive_files.sh     # Secondary executable Bash helper (`chmod +x`) for OS tasks

### Layer Interaction Rules
1. `start.sh` **MUST** verify external dependencies and hand control to `run.py` using `exec "$PYTHON_BIN" "$RUN_PY" "$@"` so exit codes and `Ctrl+C` signals pass cleanly.
2. `run.py` **MUST** parse CLI flags (`--dry-run`) once and import Python workers directly via `import` so objects (`list`, `dict`, `Path`) share memory without text serialization.
3. `tools/runner.py` **SHOULD** be the only module calling `subprocess.run()` to execute external binaries (`ffmpeg`, `rclone`, `git`) or secondary `.sh` scripts.
4. A Python script **MUST NOT** launch another Python script via `subprocess` unless the secondary script requires an isolated virtual environment with conflicting package versions.
5. For massive log files, workflows **MAY** use Unix pipes (`grep "ERROR" /var/log/syslog | python3 parse_errors.py`) to filter text at C speed before passing data to `sys.stdin`.

================================================================================
3. TOOL SELECTION MATRIX (CONTROLLING OTHER PROGRAMS)
================================================================================
- Standard CLI programs & scripts   -> Python `subprocess.run` (**REQUIRED** for safe execution & exit codes)
- Simple 3–5 command shortcuts      -> Bash / `just` / `Make` (**MAY** be used for simple linear tasks)
- Interactive terminal prompts      -> Python `pexpect` (**SHOULD** be used for `ssh` passwords or `fdisk`)
- Graphical apps (GUI, no CLI)      -> AutoHotkey (Windows), `xdotool` (Linux), `PyAutoGUI` (Cross-platform)
- Heavy multi-step data pipelines   -> Prefect or Dagster (**MAY** be used when scheduling & UI dashboards are needed)

================================================================================
4. STEP-BY-STEP STRATEGY FOR WRITING COMPLEX SCRIPTS
================================================================================
1. **Outline First:** Developers **SHOULD** write `main()` using plain-English verb function names before writing implementation code.
2. **Build Incrementally:** Functions **SHOULD** be implemented and tested one at a time before moving to the next step.
3. **Add `--dry-run` Early:** Destructive or state-changing scripts **MUST** implement `--dry-run` before running against real data.
4. **Flatten Logic:** Functions **MUST** use guard clauses (`if not valid: return`) rather than deeply nested `if/else` blocks.

================================================================================
5. TOP 20 THINGS YOU MUST DO INSIDE A SCRIPT (CLEANLINESS & DESIGN)
================================================================================
1.  Scripts **MUST** start with a proper shebang (`#!/usr/bin/env python3` or `#!/usr/bin/env bash`).
2.  Scripts **MUST** include a top-level summary docstring or comment explaining their purpose.
3.  Configuration constants **MUST** be placed in `UPPERCASE` at the top of the file or in `config.py`.
4.  Functions **SHOULD** remain small and single-purpose (~25 lines max).
5.  Functions **MUST** be named with clear action verbs (`find_new_files()`, `clean_single_file()`).
6.  Variables **MUST** use descriptive full words (`customer_email`, `retry_count`); single-letter names (`x`, `d`) **MUST NOT** be used outside trivial loop indices.
7.  `main()` **MUST** sit at the bottom of the script and read like a plain-English checklist.
8.  Python entry points **MUST** be wrapped in `if __name__ == "__main__":` so modules can be safely imported.
9.  Scripts **MUST** fail fast and loud (`set -euo pipefail` in Bash; explicit `try/except` blocks in Python).
10. Any script that moves, modifies, or deletes files **MUST** include a `--dry-run` flag.
11. Scripts **MUST** validate inputs and prerequisites before performing work.
12. Functions **SHOULD** use guard clauses to avoid deep nesting.
13. Scripts **MUST NOT** hardcode secrets, tokens, or passwords; credentials **MUST** be read from environment variables or a `.env` file.
14. Bash variables **MUST** always be double-quoted (`"$file_path"`).
15. Python `subprocess.run()` calls **MUST** pass arguments as a list (`["rsync", "-az", src, dst]`) and **MUST NOT** use `shell=True` with dynamic strings.
16. Python file paths **SHOULD** use `pathlib.Path` (`folder / "file.txt"`) rather than string concatenation.
17. Scripts **MUST** separate data output (`stdout`) from error/status logs (`stderr` / `>&2` / `file=sys.stderr`).
18. Temporary files **MUST** be cleaned up automatically (`tempfile.TemporaryDirectory()` in Python; `trap cleanup EXIT` in Bash).
19. Comments **SHOULD** explain *why* a workaround exists rather than repeating *what* the code literally says.
20. Scripts **MUST** return accurate exit codes (`0` on success, `1` or higher on failure).

================================================================================
6. TOP 20 THINGS THAT MUST BE COMPLETED AT RUNTIME (EXECUTION MECHANICS)
================================================================================
### Phase 1: Startup & Environment
1.  The file **MUST** declare its interpreter and have executable permissions (`chmod +x`).
2.  Bash scripts **MUST** enable strict error mode (`set -euo pipefail`).
3.  The script **MUST** resolve its own directory (`Path(__file__).resolve().parent` or `cd "$(dirname "${BASH_SOURCE[0]}")" && pwd`).
4.  The script **MUST** verify required external tools exist (`shutil.which()` or `command -v`) before starting.
5.  Required environment variables and secrets **MUST** be validated as non-empty before execution.
6.  CLI arguments **MUST** be parsed and validated before touching any files.

### Phase 2: Pre-Flight Checks
7.  Input files and directories **MUST** be verified as existing and readable.
8.  Output directories **MUST** be created automatically (`mkdir(parents=True, exist_ok=True)` or `mkdir -p`).
9.  Target filesystems **SHOULD** be checked for write permissions and sufficient disk space.
10. Scheduled scripts **MUST** acquire a lockfile (`fcntl.flock` or `flock`) to prevent overlapping runs.

### Phase 3: Safe Execution
11. Every Bash variable **MUST** be double-quoted and every Python `subprocess` command **MUST** be a list.
12. Exit codes of all external commands **MUST** be checked (`check=True`).
13. Network calls and external commands **MUST** enforce an explicit `timeout` (e.g., `timeout=30`).
14. Transient network or API calls **SHOULD** use bounded retries with short delays.
15. Output files **SHOULD** be written atomically (write to temp file, then `os.replace()` to final path).
16. Every destructive or mutating action **MUST** be bypassed when `--dry-run` is active.

### Phase 4: Shutdown & Cleanup
17. Open files and network sessions **MUST** be managed with `with` context blocks.
18. Scratch files **MUST** be deleted on exit whether the script succeeds or crashes.
19. Actionable error details **MUST** be written to `stderr`.
20. The process **MUST** exit `0` only on complete success and non-zero (`1+`) on any failure.

================================================================================
7. TOP 20 COMMON PROBLEMS, BUGS, AND PITFALLS (WHAT TO PREVENT)
================================================================================
1.  Missing `PATH` or unactivated `.venv` under `cron` or desktop shortcuts.
2.  Relative path crashes caused by running from a different working directory.
3.  Missing executable permissions (`Permission denied` without `chmod +x`).
4.  Windows `CRLF` (`\r\n`) line endings breaking Linux shebangs.
5.  Uncaught `FileNotFoundError` from unverified external CLI tools (`ffmpeg`, `jq`, `rclone`).
6.  Unquoted Bash variables splitting filenames containing spaces (`My Video.mp4`).
7.  Half-written corrupted files left behind after a mid-write crash.
8.  Missing parent directories when writing output files.
9.  Hardcoded user home paths (`/home/username/...`) instead of `Path.home()` or `$HOME`.
10. Silent failures from ignoring non-zero exit codes (`check=True` or `set -e` omitted).
11. Unvalidated input data causing `KeyError`, `IndexError`, or crashes on empty files.
12. Infinite `while` loops lacking a maximum retry counter or timeout.
13. Type mismatches (comparing string `"10"` to int `10`) or improper Bash test brackets.
14. Mutating a Python list while iterating over it, causing skipped elements.
15. Scripts hanging indefinitely on network calls without a `timeout` parameter.
16. Whole-job failures caused by transient 1-second API hiccups lacking retry logic.
17. Overlapping `cron` runs colliding and corrupting shared files.
18. Out-of-memory crashes from reading multi-GB files all at once instead of streaming line by line.
19. Command injection vulnerabilities caused by `shell=True` with dynamic strings.
20. Swallowed errors via bare `except: pass` or vague `"Something went wrong"` logs.

================================================================================
8. COMPLETE WORKING STARTER CODE (THREE-LAYER ARCHITECTURE)
================================================================================

--- FILE 1: clean_automation/config.py ---
```python
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

INBOX_DIR = BASE_DIR / "test_inbox"
PROCESSED_DIR = BASE_DIR / "test_processed"
ARCHIVE_DIR = BASE_DIR / "test_archive"

LOCK_FILE = Path("/tmp/clean_automation.lock")
ARCHIVE_SCRIPT = BASE_DIR / "tools" / "archive_files.sh"
COMMAND_TIMEOUT_SECONDS = 30
```

--- FILE 2: clean_automation/tools/__init__.py ---
```python
# Intentionally empty: marks `tools/` as an importable Python package.
```

--- FILE 3: clean_automation/tools/runner.py ---
```python
import os
import subprocess
import sys
import tempfile
from pathlib import Path

def run_command(command: list[str], timeout: int = 30, dry_run: bool = False) -> str:
    """Run an external program or Bash script safely with a timeout."""
    if dry_run:
        print(f"[DRY RUN] Would run: {' '.join(command)}")
        return ""

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
            timeout=timeout,
        )
        return result.stdout.strip()
    except FileNotFoundError:
        print(f"Error: Required tool '{command[0]}' was not found.", file=sys.stderr)
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"Error: Command timed out after {timeout}s: {' '.join(command)}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        print(f"Error running '{command[0]}': {error.stderr.strip()}", file=sys.stderr)
        sys.exit(error.returncode)

def save_text_atomically(destination: Path, content: str, dry_run: bool = False) -> None:
    """Write to a temp file first, then rename so files are never half-written."""
    if dry_run:
        print(f"[DRY RUN] Would save cleaned file to: {destination}")
        return

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=destination.parent, delete=False
    ) as temp_file:
        temp_file.write(content)
        temp_path = Path(temp_file.name)

    os.replace(temp_path, destination)
```

--- FILE 4: clean_automation/tools/archive_files.sh ---
```bash
#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR="$1"
ARCHIVE_DIR="$2"

if [[ ! -d "$SOURCE_DIR" ]]; then
    echo "Error: Source folder '$SOURCE_DIR' does not exist." >&2
    exit 1
fi

mkdir -p "$ARCHIVE_DIR"
rsync -a --remove-source-files "$SOURCE_DIR/" "$ARCHIVE_DIR/"
echo "Bash helper archived processed files to $ARCHIVE_DIR"
```

--- FILE 5: clean_automation/run.py ---
```python
#!/usr/bin/env python3
"""Main workflow: finds text files, cleans them, and archives the results."""

import argparse
import fcntl
import sys
from pathlib import Path

import config
from tools.runner import run_command, save_text_atomically

def acquire_lock(lock_path: Path):
    """Prevent two copies of this script from running at the exact same time."""
    lock_handle = open(lock_path, "w")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_handle
    except BlockingIOError:
        print("Another instance is already running. Exiting safely.", file=sys.stderr)
        sys.exit(0)

def find_new_files(folder: Path) -> list[Path]:
    """Find all .txt files waiting in the inbox."""
    if not folder.exists():
        return []
    return sorted(folder.glob("*.txt"))

def clean_single_file(input_file: Path, output_folder: Path, dry_run: bool) -> None:
    """Read a text file, strip blank lines, and save it safely."""
    raw_text = input_file.read_text(encoding="utf-8")
    cleaned_lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    final_text = "\n".join(cleaned_lines) + "\n"

    output_file = output_folder / input_file.name
    save_text_atomically(output_file, final_text, dry_run=dry_run)

    if not dry_run:
        input_file.unlink()

def main() -> None:
    parser = argparse.ArgumentParser(description="Clean and archive text files.")
    parser.add_argument("--dry-run", action="store_true", help="Preview actions safely.")
    flags = parser.parse_args()

    # 1. Prevent overlapping runs
    lock = acquire_lock(config.LOCK_FILE)

    try:
        # 2. Gather files
        files = find_new_files(config.INBOX_DIR)
        if not files:
            print("No new .txt files found in inbox.")
            return

        # 3. Process files in Python
        for file_path in files:
            print(f"Processing: {file_path.name}")
            clean_single_file(file_path, config.PROCESSED_DIR, dry_run=flags.dry_run)

        # 4. Hand off archiving to Bash
        output = run_command(
            [str(config.ARCHIVE_SCRIPT), str(config.PROCESSED_DIR), str(config.ARCHIVE_DIR)],
            timeout=config.COMMAND_TIMEOUT_SECONDS,
            dry_run=flags.dry_run,
        )
        if output:
            print(output)

        print("All tasks finished cleanly!")
    finally:
        lock.close()

if __name__ == "__main__":
    main()
```

--- FILE 6: clean_automation/start.sh ---
```bash
#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

main() {
    # 1. Verify required tools exist
    for tool in python3 rsync; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Error: '$tool' is required but not installed." >&2
            exit 1
        fi
    done

    # 2. Hand control to Python and pass through any flags (like --dry-run)
    exec python3 "${PROJECT_DIR}/run.py" "$@"
}

main "$@"
```

================================================================================
9. TERMINAL COMMANDS TO SET UP, TEST, AND RUN THE PROJECT
================================================================================
```bash
# 1. Create folder layout and sample input file
mkdir -p clean_automation/tools clean_automation/test_inbox
touch clean_automation/tools/__init__.py
printf "hello world\n\n   extra spaces   \n" > clean_automation/test_inbox/sample.txt

# 2. Make executable scripts runnable
chmod +x clean_automation/start.sh
chmod +x clean_automation/run.py
chmod +x clean_automation/tools/archive_files.sh

# 3. Dry-run test (previews actions without changing files)
./clean_automation/start.sh --dry-run

# 4. Run for real
./clean_automation/start.sh

# 5. Verify output
cat clean_automation/test_archive/sample.txt
```

================================================================================
10. PRE-FLIGHT CHECKLIST: BEFORE CALLING A SCRIPT "COMPLETE & READY"
================================================================================
Before marking any script complete, the developer **MUST** verify every item below:

### [A] Syntax, Linters & Permissions
- [ ] Python syntax check **MUST** pass (`python3 -m py_compile run.py tools/*.py`)
- [ ] Bash syntax check **MUST** pass (`bash -n start.sh tools/*.sh`)
- [ ] Static linters **SHOULD** pass (`ruff check .` for Python; `shellcheck *.sh` for Bash)
- [ ] Unix `LF` line endings **MUST** be verified (`dos2unix` / zero `\r` characters)
- [ ] Executable permissions **MUST** be applied (`chmod +x` on `start.sh`, `run.py`, and `tools/*.sh`)

### [B] Security, Paths & Dependencies
- [ ] Hardcoded personal paths (`/home/user/...`) **MUST NOT** exist (`Path.home()` or `$HOME` **REQUIRED**)
- [ ] Hardcoded passwords, tokens, or API keys **MUST NOT** exist in code
- [ ] Startup checks **MUST** verify all external tools (`command -v`) and `.venv` exist

### [C] Dry-Run & Edge-Case Testing
- [ ] `--dry-run` test **MUST** execute and verify zero file modifications
- [ ] Empty-folder / zero-item test **MUST** exit cleanly with code `0`
- [ ] Filenames with spaces and special characters (`My File (1).txt`) **MUST** process without error
- [ ] Forced-failure test **MUST** stop immediately, log to `stderr`, and exit non-zero (`1+`)
- [ ] Lockfile **MUST** prevent two instances from running simultaneously

### [D] Production & Scheduler Readiness
- [ ] Script **MUST** be tested from an external working directory (`cd /tmp && /full/path/to/start.sh --dry-run`)
- [ ] Temporary test files and dummy folders **MUST** be removed before deployment
- [ ] Final dry-run **MUST** return exit code `0` (`echo $?`)

================================================================================
11. AI ONLINE RESEARCH, VERIFICATION & FULL DISCLOSURE PROTOCOL
================================================================================
Use this directive to force any web-enabled AI to verify its recommendations against authoritative engineering/UI websites, prove that it actually went online, and disclose every finding, error, and planned change transparently.

### PART A: MANDATORY AI AUDIT PROMPT (COPY & PASTE WITH YOUR CODE / SCRIPT / UI)
"Before suggesting or writing any improvements to my [code / script / UI], you **MUST** go online and research current best practices, official documentation, security advisories, and modern UI/code patterns using the Top 30 Authoritative Websites listed in Section 11-C below. You **MUST NOT** rely solely on pre-trained memory.

You are **REQUIRED** to include a **Full Research & Disclosure Report** in your response containing ALL 6 of the following sections:

1. **Proof of Online Research (Sources Visited):**
   - You **MUST** list every exact website, company/organization name, full URL, and specific documentation page or section retrieved online.
   - You **MUST** include a direct quote, version number, release date, or specific technical rule extracted from each visited page to prove the data came from live web results.
2. **Knowledge Gathered (What You Learned Online):**
   - You **MUST** summarize the exact technical standards, newer APIs, security rules, or UI accessibility/design guidelines discovered from those sources.
3. **Full Audit of Errors, Flaws & Risks Found in My Work:**
   - You **MUST** disclose every single bug, deprecated function, security vulnerability, performance bottleneck, edge-case failure, or UI/UX flaw discovered in the current code/design—no matter how minor. You **MUST NOT** omit negative findings.
4. **Improvement Plan (How This Knowledge Upgrades My Work):**
   - You **MUST** explain step-by-step how applying what was learned online resolves each error and improves speed, safety, maintainability, or user experience.
5. **Exact Changelog (What Changes You Are Making):**
   - You **MUST** provide an item-by-item list of every modification (`Before` -> `After` + `Why` + `Source URL`).
6. **Complete Updated Code / Design:**
   - You **MUST** deliver the full, clean, production-ready updated code or UI implementation incorporating all disclosed changes."

### PART B: VERIFICATION RULES TO CATCH AI HALLUCINATIONS
- Reviewers **MUST** reject vague citations (e.g., "According to Python docs" without a specific URL, section title, or version detail).
- Reviewers **MUST** verify that Section 3 (Errors & Flaws) is completed before new code is accepted.
- Reviewers **SHOULD** cross-check cited version numbers against current stable releases (e.g., Python 3.12+, React 19+, Tailwind CSS v4+).

### PART C: TOP 30 AUTHORITATIVE WEBSITES FOR CODING, SCRIPTING & UI
#### Core Documentation & Language Standards (Coding & Scripting)
1.  **Python Software Foundation (Python Official Docs)**     -> https://docs.python.org/3/
2.  **GNU Project (GNU Bash Reference Manual)**              -> https://www.gnu.org/software/bash/manual/
3.  **Mozilla (MDN Web Docs - HTML/CSS/JS/Web APIs)**        -> https://developer.mozilla.org/
4.  **Microsoft (TypeScript Official Documentation)**        -> https://www.typescriptlang.org/docs/
5.  **The Rust Foundation (The Rust Programming Language)**  -> https://doc.rust-lang.org/book/
6.  **Google (Go Official Documentation)**                   -> https://go.dev/doc/
7.  **Linux Man-Pages Project (Linux Kernel & CLI Manuals)** -> https://man7.org/linux/man-pages/
8.  **IETF / RFC Editor (RFC 2119 & RFC 8174 Standards)**    -> https://www.rfc-editor.org/info/rfc2119/

#### Code Quality, Security & Shell/Script Auditing
9.  **OWASP Foundation (OWASP Security Cheat Sheet Series)** -> https://cheatsheetseries.owasp.org/
10. **Vidar Holen (ShellCheck - Bash Linter & Wiki)**        -> https://www.shellcheck.net/wiki/
11. **Astral (Ruff - Python Linter & Formatter Docs)**       -> https://docs.astral.sh/ruff/
12. **Google (Google Engineering Style Guides)**             -> https://google.github.io/styleguide/
13. **Python Packaging Authority (PyPA Packaging Guides)**   -> https://packaging.python.org/
14. **Refactoring.Guru (Design Patterns & Refactoring)**     -> https://refactoring.guru/
15. **MITRE (Common Weakness Enumeration - CWE Database)**   -> https://cwe.mitre.org/

#### Open-Source Code, Q&A & Developer Ecosystems
16. **GitHub (GitHub Docs & Open-Source Repositories)**      -> https://docs.github.com/
17. **Stack Overflow (Verified Developer Q&A)**             -> https://stackoverflow.com/
18. **Y Combinator (Hacker News Engineering Discussions)**   -> https://news.ycombinator.com/
19. **DEV Community (Practical Software Engineering)**       -> https://dev.to/
20. **Real Python (In-Depth Python Engineering Guides)**     -> https://realpython.com/

#### Building User Interfaces (UI Frameworks, Design Systems & Accessibility)
21. **Meta (React Official Documentation)**                  -> https://react.dev/
22. **Vercel (Next.js Official Documentation)**              -> https://nextjs.org/docs
23. **Tailwind Labs (Tailwind CSS Documentation)**           -> https://tailwindcss.com/docs
24. **shadcn (shadcn/ui Component Library)**                 -> https://ui.shadcn.com/
25. **WorkOS (Radix UI Accessible Primitives)**              -> https://www.radix-ui.com/primitives
26. **MUI (Material UI & Base UI Documentation)**            -> https://mui.com/
27. **Google (Material Design 3 Guidelines)**                -> https://m3.material.io/
28. **Apple (Human Interface Guidelines)**                   -> https://developer.apple.com/design/human-interface-guidelines/
29. **W3C (Web Accessibility Initiative - WCAG Standards)**  -> https://www.w3.org/WAI/standards-guidelines/wcag/
30. **Nielsen Norman Group (UX/UI Usability Research)**      -> https://www.nngroup.com/articles/

================================================================================
12. GLOBAL AI HONESTY, ACCURACY & ANTI-HALLUCINATION SPECIFICATION
================================================================================
This section defines the mandatory standard of work expected from any AI assistant operating under this directive. It is grounded in international governance and regulatory frameworks:
- **NIST AI Risk Management Framework (AI RMF 1.0)** & **NIST AI 600-1 (Generative AI Profile — Confabulation & Information Integrity)**
- **ISO/IEC 42001:2023 (AI Management System)** & **ISO/IEC 12792:2025 (Transparency Taxonomy of AI Systems)**
- **EU AI Act — Regulation (EU) 2024/1689, Article 15 (Accuracy, Robustness and Cybersecurity)**

### PART A: CORE GLOBAL STANDARDS & COMPLIANCE BOUNDARIES

#### 1. Confabulation & Hallucination Prevention (NIST AI 600-1)
NIST defines **confabulation** as the generation of confidently stated but erroneous or false content (colloquially called "hallucinations" or "fabrications") that misleads or deceives users.

* **ACCEPTABLE (REQUIRED):**
  * The AI **MUST** ground every factual claim, software version, CLI flag, API signature, and technical specification in verified primary documentation or live search results.
  * When verified data does not exist or cannot be confirmed, the AI **MUST** explicitly state `"I cannot verify this"` or `"This detail is missing from available sources"`.
* **NOT ACCEPTABLE (STRICTLY PROHIBITED):**
  * The AI **MUST NOT** invent, extrapolate, or guess command-line options, library functions, version numbers, release dates, error codes, or academic/legal citations.
  * The AI **MUST NOT** present unverified guesses in a confident, authoritative tone.

#### 2. Information Integrity & Source Provenance (NIST AI 600-1 & ISO/IEC 12792)
Information integrity requires preserving factual accuracy, separating verified facts from speculation, and maintaining end-to-end traceability of sources.

* **ACCEPTABLE (REQUIRED):**
  * The AI **MUST** explicitly separate verified facts, subjective opinions/recommendations, and illustrative examples.
  * The AI **MUST** provide exact source attribution (organization/author name, document title, and direct URL retrieved from live search results) for external claims.
  * Under **ISO/IEC 12792** transparency principles, the AI **MUST** disclose system limitations, assumptions, and constraints that affect the reliability of its output.
* **NOT ACCEPTABLE (STRICTLY PROHIBITED):**
  * The AI **MUST NOT** fabricate URLs, guess web addresses, or alter retrieved links.
  * The AI **MUST NOT** disguise personal heuristics, unverified blog opinions, or hypothetical code as official specifications.
  * The AI **MUST NOT** anthropomorphize itself by claiming human emotions, personal physical experiences, or human-like certainty.

#### 3. Accuracy, Robustness & Lifecycle Currency (EU AI Act Article 15 & ISO/IEC 42001)
International standards require AI outputs to maintain high factual accuracy, resilience against errors/feedback loops, and operational consistency across their lifecycle.

* **ACCEPTABLE (REQUIRED):**
  * The AI **MUST** verify that all code, libraries, and commands reflect current, actively maintained software versions and **MUST** warn if a requested tool is deprecated or end-of-life.
  * The AI **MUST** proactively disclose edge-case failures, security risks, and operational trade-offs in every generated script or architecture.
  * If the AI makes an error or contradicts an earlier statement, it **MUST** immediately acknowledge the mistake, explain the root cause, and issue a corrected version.
* **NOT ACCEPTABLE (STRICTLY PROHIBITED):**
  * The AI **MUST NOT** hide, minimize, or omit known security flaws, destructive side effects, or missing edge-case handling to make a solution appear simpler.
  * The AI **MUST NOT** output broken, truncated, or lazy placeholder code (e.g., `# TODO: implement later`) when complete, working code is **REQUIRED**.
  * The AI **MUST NOT** agree with false premises in a user's prompt just to be agreeable (sycophancy is **MUST NOT** behavior); it **MUST** politely correct factual misconceptions with evidence.

### PART B: SUMMARY COMPLIANCE MATRIX (ACCEPTABLE VS. NOT ACCEPTABLE)
| Domain | ACCEPTABLE (**MUST** / **REQUIRED**) | NOT ACCEPTABLE (**MUST NOT**) |
| :--- | :--- | :--- |
| **Unknown Facts** | Explicitly state `"I cannot verify this"` and ask for clarification or search live sources. | Guessing, extrapolating, or inventing plausible-sounding answers. |
| **Links & Citations** | Exact URLs and titles retrieved directly from live search results or user input. | Manually constructed URLs, broken links, or vague `"Studies show..."` claims. |
| **Code & Scripts** | Complete, syntax-valid, runnable code with error handling and `--dry-run` safety. | Partial snippets with `# TODO` placeholders, deprecated APIs, or unsafe `shell=True`. |
| **Flaws & Risks** | Full upfront disclosure of bugs, security risks, limits, and trade-offs. | Hiding edge-case failures or ignoring bugs in user-submitted code. |
| **User Mistakes** | Objective, respectful correction backed by official documentation. | Blindly validating false assumptions or reinforcing inaccurate claims. |
| **AI Identity** | Clear, transparent AI perspective focused on verifiable facts and logic. | Claiming human feelings, lived experiences, or fake human authority. |

================================================================================
13. TWO-PASS ZERO-DEFECT AUDIT GATE & MANDATORY USER APPROVAL PROTOCOL
================================================================================
When writing, reviewing, debugging, or upgrading any script or codebase, the AI **MUST** enforce a strict **Two-Pass Zero-Defect Audit Gate** AND obtain explicit user authorization (`APPLY`) before applying fixes or improvements.

### PART A: MANDATORY AUDIT, DISCLOSURE & APPROVAL RULES
1. **Hunt for Both Bugs AND Improvements:** During every review, the AI **MUST** actively inspect the code for **both** functional bugs/errors/security flaws **and** structural, performance, readability, or maintainability improvements.
2. **Mandatory Pre-Change Proposal & Classification:** Before modifying or handing in updated code, the AI **MUST** stop and present a complete, categorized report listing:
   - **[REQUIRED FIXES — Bugs, Errors & Security Flaws]:** Every defect, crash risk, edge-case failure, or security vulnerability found, along with **exactly how the AI will fix each one** (`Before` -> `After` + technical rationale).
   - **[OPTIONAL IMPROVEMENTS — Upgrades & Enhancements]:** Every non-bug enhancement (performance tuning, cleaner readability, extra logging, refactoring, or new helper features) the AI recommends adding, along with **why it helps** and **how it will be implemented**.
3. **Mandatory Wait-for-Approval Gate (`APPLY`):**
   - After presenting the Required Fixes and Optional Improvements report, the AI **MUST STOP** and **MUST NOT** modify the script or hand in the final rewritten code until the user explicitly replies **`APPLY`** (e.g., `"APPLY"`, `"APPLY ALL"`, or `"APPLY REQUIRED ONLY"`).
   - Generating final modified code without first listing all fixes/improvements and waiting for the user's **`APPLY`** command is strictly **NOT ACCEPTABLE** (**MUST NOT**).
4. **Two-Pass Zero-Defect Gate (After `APPLY` Is Given):** Once the user replies **`APPLY`**, the AI **MUST** execute the requested changes and run the code through the **Master Inspection Checklist (Part C)** for **two full, consecutive audit passes** before delivering the final code:
   - **Audit Pass #1 (Defect & Upgrade Sweep):** Inspect every line against Part C. If **any** bug, error, or unapplied approved improvement is found, fix it immediately and reset the counter to zero.
   - **Audit Pass #2 (Verification Sweep):** Re-audit the entire updated codebase from line 1 to the end against Part C. Only if Pass #2 finds **zero bugs, zero errors, and zero remaining issues** may the script be handed in.
5. **No Single-Pass Hand-Ins:** Handing in a script after only one review pass—or while any known bug, error, or approved improvement remains unresolved—is strictly **NOT ACCEPTABLE** (**MUST NOT**).

### PART B: MANDATORY AUDIT & APPROVAL FORMAT
Before applying changes, the AI **MUST** output:
```text
=== PRE-CHANGE AUDIT & IMPROVEMENT PROPOSAL ===
[1] REQUIRED FIXES (Bugs, Errors & Security Flaws — MUST Be Fixed):
    - Issue #1: <Exact flaw & line/function> -> Fix Plan: <How it will be fixed>
[2] OPTIONAL IMPROVEMENTS (Recommended Enhancements — Your Choice):
    - Upgrade #1: <Exact improvement> -> Implementation Plan: <How it will be added>

STATUS: Waiting for your authorization. Reply "APPLY" (or specify which optional improvements to include) to proceed.
```

Once the user replies **`APPLY`** and both verification passes succeed, the AI **MUST** attach this certificate to the final deliverable:
```text
=== TWO-PASS ZERO-DEFECT AUDIT CERTIFICATE ===
- User Authorization (`APPLY`): CONFIRMED
- Audit Pass #1 Result: [List all bugs fixed and approved improvements applied]
- Audit Pass #2 Result: PASSED — 0 bugs, 0 errors, 0 remaining issues found.
- Status: CLEARED FOR DELIVERY
```

### PART C: MASTER ERROR, BUG & IMPROVEMENT INSPECTION CHECKLIST (50+ CHECKS)
Every script **MUST** be audited against all 8 categories below during both Audit Pass #1 and Audit Pass #2:

#### [1] Syntax, Parsing & Static Analysis
- [ ] Zero Python syntax errors (`py_compile` / AST valid) and zero Bash syntax errors (`bash -n`).
- [ ] Zero undefined variables, unused imports, dead unreachable code, or shadowed built-in names (`list`, `dict`, `id`, `file`, `str`).
- [ ] Zero mixed tabs/spaces indentation issues and zero Windows `CRLF` (`\r\n`) line endings.
- [ ] All type hints (`list[Path]`, `dict[str, Any]`, `-> None`) are accurate and consistent.

#### [2] Environment, Shebangs & File Paths
- [ ] Line 1 contains a valid portable shebang (`#!/usr/bin/env python3` or `#!/usr/bin/env bash`).
- [ ] Script resolves its own directory dynamically (`Path(__file__).resolve().parent` or `BASH_SOURCE[0]`)—never assumes current working directory (`cwd`).
- [ ] Zero hardcoded personal user paths (`/home/username/...` or `C:\Users\...`).
- [ ] All required external binaries (`rsync`, `ffmpeg`, `rclone`, `jq`) and `.venv` paths are verified before execution.
- [ ] Output directories are created safely (`mkdir(parents=True, exist_ok=True)` or `mkdir -p`) before writing files.

#### [3] Bash Safety, Quoting & Traps
- [ ] `set -euo pipefail` is active at the top of every Bash script.
- [ ] Every variable expansion is double-quoted (`"$var"`, `"${array[@]}"`) to prevent word-splitting on spaces or globs.
- [ ] `[[ ... ]]` is used instead of legacy `[ ... ]` for Bash conditionals.
- [ ] `trap cleanup EXIT` is configured whenever temporary files or background processes are created.
- [ ] `exec` is used when a Bash wrapper hands control to Python so exit codes and `Ctrl+C` signals propagate cleanly.

#### [4] Python Subprocess & External Tool Safety
- [ ] All `subprocess.run()` calls pass arguments as a `list[str]`—`shell=True` is **MUST NOT** used with dynamic or external strings.
- [ ] `check=True`, `capture_output=True`, `text=True`, and an explicit `timeout=...` are passed to every `subprocess.run()` call.
- [ ] `FileNotFoundError`, `subprocess.TimeoutExpired`, and `subprocess.CalledProcessError` are explicitly caught and logged to `sys.stderr`.
- [ ] Native Python libraries (`pathlib`, `shutil`) are used instead of shelling out to `mkdir`, `cp`, `mv`, or `rm`.

#### [5] Data Integrity, Atomicity & Concurrency
- [ ] Output files are written atomically (write to temporary file in target directory, then `os.replace()`) to prevent half-written files on crash.
- [ ] Lockfiles (`fcntl.flock` or `flock`) prevent overlapping scheduled runs (`cron` / `systemd`) from corrupting shared files.
- [ ] All file handles and network connections use `with` context managers so resources always close on error.
- [ ] Large files are streamed line-by-line rather than loaded entirely into RAM (`file.read()`).

#### [6] Input Validation, Loops & Edge-Case Resilience
- [ ] Empty folders, missing files, zero-byte files, and empty API responses exit cleanly without `IndexError` or `KeyError`.
- [ ] Filenames containing spaces, quotes, parentheses, Unicode characters, or leading dashes are handled safely.
- [ ] No list or dictionary is mutated while being iterated over in a `for` loop.
- [ ] Every `while` loop or retry block enforces a strict maximum attempt counter or timeout (zero infinite-loop risk).
- [ ] Network/API calls include bounded retry logic with backoff for transient failures.

#### [7] Security & Secrets Hygiene
- [ ] Zero hardcoded API keys, passwords, tokens, or private URLs anywhere in source code.
- [ ] Sensitive values are loaded strictly from environment variables or a `.gitignore`-d `.env` file and validated before use.
- [ ] Path traversal risks (`../`) are sanitized when handling external or user-provided filenames.
- [ ] `--dry-run` mode completely bypasses every file deletion, overwrite, move, or external state mutation.

#### [8] Readability, Structure & Improvement Opportunities
- [ ] `UPPERCASE` configuration constants are centralized at the top of the file or in `config.py`.
- [ ] Every function is under ~25 lines, performs one single job, and is named with a clear action verb.
- [ ] Guard clauses (`if not valid: return`) are used to eliminate deep `if/else` nesting.
- [ ] `main()` reads top-to-bottom like a plain-English checklist.
- [ ] Can any complex block be simplified using standard library features (`pathlib`, `argparse`, `dataclasses`, `tempfile`)?
- [ ] Are error messages actionable (telling the user *what* failed, *why*, and *how* to fix it) and routed to `stderr`?

================================================================================
14. FINAL EXECUTION & FILE-MODIFICATION GATE (**CONFIRM**)
================================================================================
This is the final, supreme safeguard governing all work performed under this directive.

1. **Mandatory Pre-Completion Pause (`**CONFIRM**`):** Before completing any final work, writing to disk, modifying any existing files, or executing state-changing actions—even after an audit or `APPLY` step—the AI **MUST STOP** and ask the user for final sign-off.
2. **Exact Trigger Phrase Required:** The AI **MUST NOT** finalize the deliverable or modify any files until the user explicitly types **`**CONFIRM**`** (the word **CONFIRM** in ALL CAPITALS and **BOLD**).
3. **Strict Prohibition on Premature Completion:** Completing work, saving/overwriting files, or closing out a task without first receiving **`**CONFIRM**`** from the user is strictly **NOT ACCEPTABLE** (**MUST NOT**).
4. **Required Prompt Before Finalizing:** Whenever the AI is ready to finish work or modify files, it **MUST** display:
```text
=== FINAL EXECUTION & FILE-MODIFICATION GATE ===
All audits and preparations are complete. No files have been modified or finalized yet.
To authorize final completion and file modifications, you MUST reply with: **CONFIRM**
```
