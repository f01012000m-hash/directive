#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

MEGA & LOCAL SENSITIVE DATA HUNTER v3.10 (mega_sensitive_hunter_v3_10.py)

What this program does (in plain language):
This script helps you find passwords, API keys, and personal information
stored in your files, so you can protect or remove them. It is written for
people who are new to programming and want a safe, easy-to-use desktop tool.

It opens an Ubuntu desktop window with standard Python tools. Optional Registry parsing uses python-registry when installed.
Includes a live STORAGE SCOPE SWITCH at the top of the window:
"MEGA Cloud Drive Only": Restricts browsing & scanning strictly to
           your rclone MEGA mount (/home/developer/MEGA) and reads 1 file at
           a time so MEGA never rate-limits your connection.
"Local Drive Only": Restricts browsing & scanning strictly to your
           local drive (/home/developer), hiding /home/developer/MEGA completely
           while enabling fast multi-threaded SSD scanning.
Highlights every True/False (Yes/No) toggle in the left UI column and in
       a clearly marked FEATURE TOGGLE ZONE at the top of this file.
Detects prefixed & standard passwords, secrets, API keys, tokens,
       usernames, emails, phone numbers, SSNs, and Luhn-validated credit cards.
Supports live Pause, Resume, Stop, and non-destructive Redaction.
Matches are color-highlighted in the preview: red = Critical, orange = High, yellow = Medium.

Quick start (about 30 seconds):
    1. Install Python 3 and Tkinter (setup steps below).
    2. Run: python3 mega_sensitive_hunter_v3_10.py
    3. Click "Browse Folder/File..." to choose a folder, then "Start Scan".
    You will see: settings and toggles at the top, a list of files with
    matches on the left, and a preview on the right. Sensitive values are
    hidden as [REDACTED ...] by default.

Who it is for: anyone who wants to find and protect sensitive data in their
own files. All advanced options live in the FEATURE TOGGLE ZONE below; the
defaults are safe, so you can simply run it.

Checkpoint and resume (Toggle 18):
    When enabled, results and progress are saved every 5 minutes and after
    each completed top-level folder. Checkpoint files are stored in your
    home folder with root and settings identifiers. A fresh scan asks before
    replacing an existing checkpoint. Click "Resume Scan" after a crash to
    skip completed folders and files; only unfinished work is retried.
    Redaction ON saves redacted findings. Redaction OFF saves raw findings
    with owner-only file permissions.

Admin Panel:
    Click "Admin Panel" beside the Target Path field. The Options tab contains
    every feature switch, including Storage Scope. File Types has independent
    dotless extension/category switches and an Add field accepting comma-separated
    names such as "txt, log, env". Keywords has independent switches and an Add
    field accepting comma-separated keywords. Locations & Folders controls the
    current root, additional folder locations, folder names, and file names.
    Changes are staged only: Save applies them and writes
    ~/.mega_sensitive_hunter_admin.json; Close without Save discards them.
    Dry Run is an immediate safety switch: while ON, Save and Save Profile do
    not write or apply changes. Save Profile prompts for a profile name in the
    panel and saves the current selections in
    ~/.mega_sensitive_hunter_admin_profiles.json, then applies them. Multi-part
    file types such as tar.gz are matched by their complete filename suffix.
    Additional locations must exist inside the current target and inside the
    active MEGA/local scope. The original comma-separated keyword and extension
    filter boxes still work; their filters are applied in addition to Admin rules.

One-time setup on Ubuntu:
    sudo apt update && sudo apt install -y python3-tk
    chmod +x /home/developer/Documents/mega_sensitive_hunter_v3_10.py
    /home/developer/Documents/mega_sensitive_hunter_v3_10.py

"""

from __future__ import annotations

import bisect
import copy
import hashlib
import json
import math
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback

try:
    from Registry import Registry
except ImportError:
    Registry = None
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# ==================================================================
# Folder Paths & Limits (Customizable Settings)
# ==================================================================
MEGA_MOUNT_FOLDER = "/home/developer/MEGA"
LOCAL_DRIVE_ROOT_FOLDER = "/home/developer"

# Maximum file size to scan in Megabytes (2 MB keeps cloud downloads fast)
MAXIMUM_FILE_SIZE_MB = 2

# Number of worker threads when Fast Parallel Scanning is turned ON (True/Yes)
PARALLEL_WORKER_COUNT = 4

# Maximum characters shown per line in the preview box
MAX_PREVIEW_LINE_CHARACTERS = 400

# Where saved keyword presets are stored in your home folder
PRESET_SAVE_FILE = Path.home() / ".mega_sensitive_hunter_presets.json"
FILTER_PRESET_SAVE_FILE = Path.home() / ".mega_sensitive_hunter_filter_presets.json"
DEFAULT_CHECKPOINT_SAVE_FILE = Path.home() / ".mega_sensitive_hunter_checkpoint.json"
CHECKPOINT_SAVE_FILE = DEFAULT_CHECKPOINT_SAVE_FILE
CHECKPOINT_INTERVAL_SECONDS = 300
ADMIN_SETTINGS_SAVE_FILE = Path.home() / ".mega_sensitive_hunter_admin.json"
ADMIN_PROFILES_SAVE_FILE = Path.home() / ".mega_sensitive_hunter_admin_profiles.json"

# File types shown in the Admin Panel. Unknown extensions remain scannable
# unless the user explicitly disables them or uses the extension filter box.
ADMIN_COMMON_TEXT_EXTENSIONS = {
    ".txt", ".text", ".log", ".env", ".json", ".csv", ".ini", ".cfg",
    ".conf", ".config", ".properties", ".yaml", ".yml", ".toml", ".xml",
    ".sql", ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".html", ".htm", ".css", ".scss", ".sass", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".java", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".go", ".rs", ".rb", ".php", ".pl", ".swift", ".kt", ".kts", ".lua",
    ".r", ".md", ".markdown", ".rst", ".tex", ".svg",
}
ADMIN_CATEGORIES = ("hidden", "hives", "no_extension", "binary", "text")

# Minimum Shannon entropy for a random-looking token to be flagged
ENTROPY_THRESHOLD = 4.5

# Longest token (in characters) considered for random-token detection
MAX_TOKEN_LENGTH = 200

# Fraction of control bytes in a file sample that marks it as binary
BINARY_CONTROL_CHAR_RATIO = 0.30

# Windows Registry hive filenames (no extension) to include when hive scanning is enabled
HIVE_FILENAMES = {
    "SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT", "COMPONENTS",
    "DRIVERS", "ELAM", "BCD-Template", "BBI", "userdiff",
    "NTUSER.DAT", "UsrClass.dat", "Amcache.hve", "BCD", "Settings.dat",
    "ActivationStore.dat", "Diff.hve", "Registry.dat", "Delta.hve",
}
HIVE_FILENAMES_UPPER = {name.upper() for name in HIVE_FILENAMES}

# Hive-related extensions to include when hive scanning is enabled.
# Known .dat hives are matched by filename above, so arbitrary .dat files stay excluded.
HIVE_EXTENSIONS = {".hve", ".log", ".log1", ".log2", ".alt", ".sav", ".blf", ".regtrans-ms"}

# ==================================================================
# [FEATURE TOGGLE ZONE] - ALL YES/NO (True/False) SWITCHES ARE LISTED HERE
# Change any value below to True (Yes / ON) or False (No / OFF).
# Every single switch below can ALSO be toggled live in BLUE inside the UI!
# ==================================================================

# TOGGLE 0 - Start in MEGA Cloud Drive mode?
# True  = Yes (Browse & scan ONLY inside /home/developer/MEGA)
# False = No  (Browse & scan ONLY Local Drive; /home/developer/MEGA is hidden)
START_IN_MEGA_MODE = True

# TOGGLE 1 - Hide sensitive values with [REDACTED] placeholders?
# True  = Yes / ON  (Safe mode: masks passwords, keys, and PII on screen)
# False = No  / OFF (Shows raw unmasked values on screen and in reports)
START_WITH_REDACTION_ON = True

# TOGGLE 2 - Automatically scan for built-in secrets, usernames & personal data?
# True  = Yes / ON  (Uses all built-in rules + your custom keywords)
# False = No  / OFF (Only searches for your custom keywords box)
START_WITH_AUTO_DETECT_ON = True

# TOGGLE 3 - Ignore UPPERCASE vs lowercase differences when searching?
# True  = Yes / ON  ("Password" matches "password" and "PASSWORD")
# False = No  / OFF (Case-sensitive exact letter matching only)
START_WITH_IGNORE_CASE_ON = True

# TOGGLE 4 - Only show Medium, High, and Critical probability matches?
# True  = Yes / ON  (Hides Low-probability matches like IPv4 addresses)
# False = No  / OFF (Shows all matches including Low probability)
START_WITH_MEDIUM_AND_HIGH_ONLY = True

# TOGGLE 5 - Detect long random-looking token strings (high Shannon entropy)?
# True  = Yes / ON  (Catches random 24+ character API keys without prefixes)
# False = No  / OFF (Only uses named rules and custom keywords)
START_WITH_RANDOM_TOKEN_DETECTION = True

# TOGGLE 6 - Fast Parallel Scanning (multiple files at the same time)?
# True  = Yes / ON  (Best for Local Drive SSDs; scans 4 files at once)
# False = No  / OFF (Best for rclone MEGA cloud drive; avoids API rate limits)
START_WITH_FAST_PARALLEL_SCANNING = False

# TOGGLE 7 - Skip symbolic links (folder shortcuts) so circular links never loop?
# True  = Yes / ON  (Safe mode: skips symlinks to prevent infinite loops)
# False = No  / OFF (Follows symbolic links during scans)
START_WITH_SKIP_SYMBOLIC_LINKS = True

# TOGGLE 8 - Skip noisy system & build folders (.git, node_modules, __pycache__)?
# True  = Yes / ON  (Skips dependency/cache folders for cleaner results)
# False = No  / OFF (Scans inside every folder without skipping)
START_WITH_SKIP_EXCLUDED_FOLDERS = True

# TOGGLE 9 - Start the desktop window in Dark Mode?
# True  = Yes / ON  (Dark background theme)
# False = No  / OFF (Bright Light background theme)
START_WITH_DARK_MODE_ON = True

# TOGGLE 10 - Preview actions without saving anything (exports, presets, shortcuts)?
# True  = Yes / ON  (Dry run: shows what WOULD happen, writes nothing)
# False = No  / OFF (Actions really save files)
START_WITH_DRY_RUN = False

# TOGGLE 11 - Show technical error details when something goes wrong?
# True  = Yes / ON  (Debug mode: includes full tracebacks in error dialogs)
# False = No  / OFF (Friendly error messages only)
START_WITH_DEBUG_MODE = False

# TOGGLE 12 - Parse Windows Registry hives with python-registry?
# True  = Yes / ON  (Uses python-registry when installed; friendly fallback otherwise)
# False = No  / OFF (Does not parse Registry hives with the optional parser)
START_WITH_REGISTRY_SCAN = False

# TOGGLE 13 - Scan Registry hive files as raw text?
# True  = Yes / ON  (Scans binary hive content as text; may produce fragmented matches)
# False = No  / OFF (Does not raw-scan hive files)
START_WITH_RAW_HIVE_SCAN = False

# TOGGLE 14 - Include hidden files and folders in scans?
# True  = Yes / ON  (Includes dotfiles and hidden folders unless another safety rule skips them)
# False = No  / OFF (Skips hidden files and folders)
START_WITH_HIDDEN_FILES = True

# TOGGLE 15 - Red Team results: show all findings?
# True  = Yes / ON  (Shows Low, Medium, High, and Critical findings)
# False = No  / OFF (Uses the normal probability filter unless Blue Team is active)
START_WITH_RED_TEAM = False

# TOGGLE 16 - Blue Team results: show only Medium and High findings?
# True  = Yes / ON  (Shows only Medium and High findings)
# False = No  / OFF (Uses the normal probability filter unless Red Team is active)
START_WITH_BLUE_TEAM = False

# TOGGLE 17 - Reduce UI animation for accessibility and performance?
# True  = Yes / ON  (Uses static scan status text and disables the optional pulse)
# False = No  / OFF (Allows the optional subtle scan-status pulse)
START_WITH_REDUCED_MOTION = True

# TOGGLE 18 - Save results and folder progress for crash recovery?
# True  = Yes / ON  (Writes an atomic checkpoint every 5 minutes and after each folder)
# False = No  / OFF (Uses the normal scan without checkpoint and resume)
START_WITH_CHECKPOINT_ON = True

# ---------- END OF FEATURE TOGGLE ZONE ----------

# Stable Admin Panel option keys and their startup values.
ADMIN_OPTION_DEFAULTS = {
    "0": START_IN_MEGA_MODE,
    "1": START_WITH_REDACTION_ON,
    "2": START_WITH_AUTO_DETECT_ON,
    "3": START_WITH_IGNORE_CASE_ON,
    "4": START_WITH_MEDIUM_AND_HIGH_ONLY,
    "5": START_WITH_RANDOM_TOKEN_DETECTION,
    "6": START_WITH_FAST_PARALLEL_SCANNING,
    "7": START_WITH_SKIP_SYMBOLIC_LINKS,
    "8": START_WITH_SKIP_EXCLUDED_FOLDERS,
    "9": START_WITH_DARK_MODE_ON,
    "10": START_WITH_DRY_RUN,
    "11": START_WITH_DEBUG_MODE,
    "12": START_WITH_REGISTRY_SCAN,
    "13": START_WITH_RAW_HIVE_SCAN,
    "14": START_WITH_HIDDEN_FILES,
    "15": START_WITH_RED_TEAM,
    "16": START_WITH_BLUE_TEAM,
    "17": START_WITH_REDUCED_MOTION,
    "18": START_WITH_CHECKPOINT_ON,
}


# Default keywords pre-filled in the keyword box
DEFAULT_CUSTOM_KEYWORDS = [
    "password", "passwd", "pwd", "secret", "token", "api_key",
    "access_key", "auth_token", "client_secret", "private_key",
    "username", "user_name", "userid", "user_id", "login", "uid",
    "<GUID>", "<RID>", "<Interface-GUID>", "<Profile-GUID>", ".xml"
]

# Exact file and folder names to include even when extension filters would skip them.
TARGET_FILE_NAMES = {
    "PROTECT", "NGC", "Credentials", "Login Data", "Local State",
    "key4.db", ".ssh", "gnupg", ".gnupg", "id_rsa",
}
TARGET_FOLDER_NAMES = {
    "PROTECT", "NGC", "Credentials", ".ssh", "gnupg", ".gnupg",
}
TARGET_FILE_NAMES_CASEFOLD = {name.casefold() for name in TARGET_FILE_NAMES}
TARGET_FOLDER_NAMES_CASEFOLD = {name.casefold() for name in TARGET_FOLDER_NAMES}

# Binary/media file extensions skipped automatically so videos/images aren't read
IGNORED_BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".mov", ".avi", ".mkv", ".webm",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".class", ".pyc", ".pyo",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".bin", ".dat", ".iso",
    ".jar", ".war", ".deb", ".rpm", ".apk", ".dmg"
}

# Folders skipped when Toggle 8 ("Skip System/Build Folders") is True/ON
EXCLUDED_FOLDER_NAMES = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "__pycache__", ".venv", "venv", ".idea", ".vscode",
    ".mypy_cache", ".pytest_cache", "coverage", ".next", ".nuxt",
    "target", "bin", "obj", ".terraform", ".gradle", ".rclone"
}

# Numeric ranking for probability/severity levels
PROBABILITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

# ==================================================================
# BUILT-IN DETECTION RULES (SECRETS, USERNAMES & PERSONAL DATA)
# ==================================================================

DETECTION_RULES = [
    # --- CRITICAL PROBABILITY ---
    {
        "id": "AWS Secret Access Key",
        "probability": "CRITICAL",
        "pattern": r"\baws(?:_?secret)?(?:_?access)?_?key\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        "group": 1
    },
    {
        "id": "Amazon Bedrock API Key (Long-lived)",
        "probability": "CRITICAL",
        "pattern": r"\bABSK[A-Za-z0-9+/]{109,}=*(?![A-Za-z0-9+/=])"
    },
    {
        "id": "Microsoft Azure Storage Account Key",
        "probability": "CRITICAL",
        "pattern": r"\bAccountKey=([A-Za-z0-9+/]{60,}={0,2})",
        "group": 1
    },
    {
        "id": "GitHub Token",
        "probability": "CRITICAL",
        "pattern": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
    },
    {
        "id": "Stripe Live/Test Key",
        "probability": "CRITICAL",
        "pattern": r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"
    },
    {
        "id": "Slack Token",
        "probability": "CRITICAL",
        "pattern": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
    },
    {
        "id": "Private Key Block",
        "probability": "CRITICAL",
        "pattern": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    },

    # --- HIGH PROBABILITY ---
    {
        "id": "AWS Access Key ID",
        "probability": "HIGH",
        "pattern": r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"
    },
    {
        "id": "Google API Key",
        "probability": "HIGH",
        "pattern": r"\bAIza[0-9A-Za-z_-]{35}\b"
    },
    {
        "id": "NVIDIA NGC API Key",
        "probability": "HIGH",
        "pattern": r"\bnvapi-[A-Za-z0-9_-]{16,}\b"
    },
    {
        "id": "Amazon Bedrock API Key (Short-lived)",
        "probability": "HIGH",
        "pattern": r"\bbedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9_-]*={0,2}(?![A-Za-z0-9_+/=-])"
    },
    {
        "id": "JWT Token",
        "probability": "HIGH",
        "pattern": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    },
    {
        "id": "Bearer / Basic Auth Header",
        "probability": "HIGH",
        "pattern": r"\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{16,})",
        "group": 1
    },
    {
        "id": "URL With Embedded Credentials",
        "probability": "HIGH",
        "pattern": r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"
    },
    {
        "id": "Prefixed Password / Secret / Key / Token Assignment",
        "probability": "HIGH",
        "pattern": (
            r"\b[A-Za-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)\b"
            r"\s*[:=]\s*['\"]?([^\s'\",;#]{3,})['\"]?"
        ),
        "group": 1
    },
    {
        "id": "Credit Card Number (Luhn Validated)",
        "probability": "HIGH",
        "pattern": r"\b(?:\d[ -]?){13,19}\b",
        "validator": "luhn"
    },
    {
        "id": "Social Security Number (SSN)",
        "probability": "HIGH",
        "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
        "validator": "ssn"
    },

    # --- MEDIUM PROBABILITY ---
    {
        "id": "Prefixed Username / Login / UID Assignment",
        "probability": "MEDIUM",
        "pattern": (
            r"\b[A-Za-z0-9_-]*(?:username|user[_-]?name|userid|user[_-]?id|login|uid)\b"
            r"\s*[:=]\s*['\"]?([^\s'\",;#]{2,})['\"]?"
        ),
        "group": 1
    },
    {
        "id": "Email Address",
        "probability": "MEDIUM",
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    },
    {
        "id": "Phone Number",
        "probability": "MEDIUM",
        "pattern": r"(?<![\d.])(?:\+?\d{1,3}[-.\s]?)?\d{3}[-.\s]?\d{3}[-.\s]?\d{4}(?![\d.])",
        "validator": "phone"
    },

    # --- LOW PROBABILITY ---
    {
        "id": "IPv4 Address",
        "probability": "LOW",
        "pattern": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
    }
]
RANDOM_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
ALLOWED_EXACT_VALUES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

DESIGN_TOKENS = {
    "spacing_xs": 2,
    "spacing_sm": 4,
    "spacing_md": 8,
    "spacing_lg": 12,
    "font_body": ("TkDefaultFont", 9),
    "font_bold": ("TkDefaultFont", 9, "bold"),
    "font_title": ("TkDefaultFont", 10, "bold"),
    "font_mono": ("TkFixedFont", 10),
    "tree_row_height": 26,
    "focus_width": 2,
}

# Color palettes and shared design tokens

LIGHT_THEME = {
    "bg": "#f3f4f6",
    "panel": "#ffffff",
    "text": "#111827",
    "entry_bg": "#ffffff",
    "btn_bg": "#e5e7eb",
    "btn_fg": "#111827",
    "scan_bg": "#15803d",
    "pause_bg": "#b45309",
    "stop_bg": "#b91c1c",
    "toggle_blue_fg": "#0369a1",
    "toggle_blue_bg": "#e0f2fe",
    "mega_badge": "#0284c7",
    "local_badge": "#1d4ed8",
    "tree_bg": "#ffffff",
    "tree_sel": "#dbeafe",
    "status_bg": "#e5e7eb",
    "accent": "#b91c1c",
    "accent_light": "#7f1d1d",
    "info": "#1d4ed8",
    "metal": "#9ca3af",
    "critical": "#b91c1c",
    "critical_text": "#ffffff",
    "high": "#c2410c",
    "high_text": "#111827",
    "medium": "#ca8a04",
    "medium_text": "#111827",
    "summary_bg": "#e5e7eb",
    "summary_fg": "#111827",
    "filter_bg": "#e5e7eb",
    "filter_fg": "#111827",
    "muted_text": "#4b5563",
    "focus_ring": "#7f1d1d"
}
DARK_THEME = {
    "bg": "#0b0d10",
    "panel": "#151a21",
    "text": "#e5e7eb",
    "entry_bg": "#1f2937",
    "btn_bg": "#3b1d24",
    "btn_fg": "#f3f4f6",
    "scan_bg": "#7f1d1d",
    "pause_bg": "#a16207",
    "stop_bg": "#7f1d1d",
    "toggle_blue_fg": "#e5a3a3",
    "toggle_blue_bg": "#2a1618",
    "mega_badge": "#7f1d1d",
    "local_badge": "#991b1b",
    "tree_bg": "#11151a",
    "tree_sel": "#3f1d26",
    "status_bg": "#151a21",
    "accent": "#b45454",
    "accent_light": "#e5a3a3",
    "info": "#93c5fd",
    "metal": "#4b5563",
    "critical": "#7f1d1d",
    "critical_text": "#fee2e2",
    "high": "#9a3412",
    "high_text": "#ffedd5",
    "medium": "#a16207",
    "medium_text": "#fef3c7",
    "summary_bg": "#1f2937",
    "summary_fg": "#e5e7eb",
    "filter_bg": "#3b1d24",
    "filter_fg": "#f3f4f6",
    "muted_text": "#9ca3af",
    "focus_ring": "#e5a3a3"
}

# ==================================================================
# PATH SCOPE HELPERS (ENFORCES MEGA VS. LOCAL ISOLATION)
# ==================================================================


def is_path_inside_folder(candidate_path: Path, parent_folder: Path) -> bool:
    """Returns True if candidate_path is equal to or inside parent_folder."""
    try:
        cand_resolved = candidate_path.expanduser().resolve()
        parent_resolved = parent_folder.expanduser().resolve()
        return cand_resolved == parent_resolved or parent_resolved in cand_resolved.parents
    except (OSError, RuntimeError):
        cand_str = os.path.abspath(os.path.expanduser(str(candidate_path)))
        parent_str = os.path.abspath(os.path.expanduser(str(parent_folder)))
        try:
            return os.path.commonpath([cand_str, parent_str]) == parent_str
        except ValueError:
            return False


def is_path_in_allowed_scope(
    candidate_path: Path, mega_mode: bool, mega_path: Path, local_root: Path
) -> bool:
    """Returns whether a path resolves inside the active storage scope."""
    if mega_mode:
        return is_path_inside_folder(candidate_path, mega_path)
    return (
        is_path_inside_folder(candidate_path, local_root)
        and not is_path_inside_folder(candidate_path, mega_path)
    )


# ==================================================================
# DATA MODELS
# ==================================================================


@dataclass
class MatchFinding:
    """Represents a single sensitive item detected on a specific line."""
    file_path: str
    line_number: int
    line_start_col: int
    line_end_col: int
    rule_name: str
    probability: str
    raw_secret: str
    full_line_text: str
    global_start: int
    global_end: int


@dataclass
class FileScanSummary:
    """Holds all findings and metadata for one scanned file."""
    file_path: str
    size_bytes: int
    findings: List[MatchFinding] = field(default_factory=list)
    skipped: bool = False
    skip_reason: str = ""
    checkpoint_redacted: bool = False

    def filtered_findings(self, med_high_only: bool, team_mode: str = "") -> List[MatchFinding]:
        """Returns findings visible under the active probability and team filters."""
        if team_mode == "RED":
            return list(self.findings)
        if team_mode == "BLUE":
            return [
                finding for finding in self.findings
                if PROBABILITY_RANK.get(finding.probability, 0) in (2, 3)
            ]
        if not med_high_only:
            return list(self.findings)
        return [finding for finding in self.findings if PROBABILITY_RANK.get(finding.probability, 0) >= 2]

    def highest_probability(self, med_high_only: bool = False, team_mode: str = "") -> str:
        """Returns the highest probability label among visible findings in this file."""
        relevant = self.filtered_findings(med_high_only, team_mode)
        if not relevant:
            return "NONE"
        best = max(relevant, key=lambda finding: PROBABILITY_RANK.get(finding.probability, 0))
        return best.probability


def severity_counts(
    summaries: Sequence[FileScanSummary], med_high_only: bool, team_mode: str
) -> Dict[str, int]:
    """Counts visible findings by probability for the summary dashboard."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for summary in summaries:
        for finding in summary.filtered_findings(med_high_only, team_mode):
            counts[finding.probability] = counts.get(finding.probability, 0) + 1
    return counts


def result_sort_value(
    summary: FileScanSummary, column: str, med_high_only: bool, team_mode: str
) -> object:
    """Returns the value used to sort one result column."""
    if column == "file_name":
        return Path(summary.file_path).name.lower()
    if column == "matches":
        return len(summary.filtered_findings(med_high_only, team_mode))
    if column == "folder":
        return str(Path(summary.file_path).parent).lower()
    return PROBABILITY_RANK.get(summary.highest_probability(med_high_only, team_mode), 0)


# ==================================================================
# VALIDATION & TEXT ANALYSIS FUNCTIONS
# ==================================================================


def passes_luhn_credit_card_check(candidate_text: str) -> bool:
    """Validates credit card numbers using the Luhn checksum formula."""
    digits = [int(ch) for ch in candidate_text if ch.isdigit()]
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
        if digit > 9:
            digit -= 9
        checksum += digit
    return (checksum % 10) == 0


def is_valid_ssn_format(ssn_text: str) -> bool:
    """Verifies that a 9-digit SSN does not use invalid area/group/serial zeros."""
    parts = ssn_text.split("-")
    if len(parts) != 3 or [len(part) for part in parts] != [3, 2, 4]:
        return False
    if not all(part.isdigit() for part in parts):
        return False
    area, group, serial = parts
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def is_plausible_phone_number(phone_text: str) -> bool:
    """Verifies a 10-digit North American phone number has a valid area code."""
    digits = "".join(ch for ch in phone_text if ch.isdigit())
    if len(digits) == 11 and digits[0] == "1":
        digits = digits[1:]
    if len(digits) != 10:
        return False
    return digits[0] not in ("0", "1")


def calculate_randomness_entropy(text: str) -> float:
    """Calculates Shannon entropy (randomness score) to spot generated API tokens."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((freq / length) * math.log2(freq / length) for freq in counts.values())


def get_line_start_positions(full_text: str) -> List[int]:
    """Finds the starting character index of every line in the file."""
    starts = [0]
    for match in re.finditer("\n", full_text):
        starts.append(match.end())
    return starts


def index_to_line_and_column(line_starts: List[int], char_index: int) -> Tuple[int, int]:
    """Converts a global character index into (1-based line_number, 0-based column)."""
    line_idx = bisect.bisect_right(line_starts, char_index) - 1
    return line_idx + 1, char_index - line_starts[line_idx]


def extract_single_line(full_text: str, line_starts: List[int], line_number: int) -> str:
    """Returns the text of a single line without newline endings."""
    start = line_starts[line_number - 1]
    end = line_starts[line_number] if line_number < len(line_starts) else len(full_text)
    return full_text[start:end].rstrip("\r\n")


def parse_comma_separated_keywords(raw_text: str) -> List[str]:
    """Splits and deduplicates comma-separated keywords entered by the user."""
    seen = set()
    result = []
    for item in raw_text.split(","):
        word = item.strip()
        if word and word.lower() not in seen:
            seen.add(word.lower())
            result.append(word)
    return result


def parse_extension_filter_box(raw_text: str) -> Optional[set]:
    """Converts '.txt, .log, env' into a normalized set of extensions or None."""
    cleaned = raw_text.replace(",", " ").strip()
    if not cleaned:
        return None
    exts = set()
    for part in cleaned.split():
        ext = part.strip().lower()
        if ext:
            exts.add(ext if ext.startswith(".") else "." + ext)
    return exts or None


def write_json_atomic(path: Path, data: dict) -> None:
    """Writes JSON through a temporary file so interruption cannot corrupt the original."""
    temporary_path = path.with_name(f".{path.name}.tmp")
    try:
        temporary_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def read_json_object(path: Path) -> dict:
    """Reads a JSON object and rejects arrays, scalars, and malformed structures."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


def normalize_admin_extension(value: str) -> str:
    """Returns a lowercase, dotless Admin Panel file-type name."""
    return value.strip().lower().lstrip(".")


def admin_extension_to_file_extension(value: str) -> str:
    """Converts a dotless Admin Panel name to the scanner's extension form."""
    normalized = normalize_admin_extension(value)
    return "." + normalized if normalized else ""


def parse_admin_file_types(raw_text: str) -> List[str]:
    """Parses comma, semicolon, or whitespace-separated file-type names."""
    return [
        normalized
        for part in re.split(r"[,;\s]+", raw_text.strip())
        if (normalized := normalize_admin_extension(part))
    ]


def admin_path_key(value: str) -> str:
    """Returns a stable absolute path key for Admin Panel locations."""
    try:
        return str(Path(value).expanduser().resolve())
    except (OSError, RuntimeError):
        return os.path.abspath(os.path.expanduser(value))


def default_admin_file_types() -> List[dict]:
    """Creates the initial file-type switches without changing scan defaults."""
    entries: List[dict] = []
    seen = set()

    def add(value: str, enabled: bool, kind: str = "extension") -> None:
        normalized = normalize_admin_extension(value) if kind == "extension" else value.lower()
        key = (kind, normalized)
        if normalized and key not in seen:
            seen.add(key)
            entries.append({"value": normalized, "enabled": enabled, "kind": kind, "explicit": False})

    for extension in sorted(IGNORED_BINARY_EXTENSIONS):
        add(extension, True)
    for extension in sorted(HIVE_EXTENSIONS):
        add(extension, True)
    for extension in sorted(ADMIN_COMMON_TEXT_EXTENSIONS):
        add(extension, True)
    for category in ADMIN_CATEGORIES:
        add(category, category != "binary", "category")
    return entries


def default_admin_settings(root_folder: str) -> dict:
    """Creates the persistent settings used by the Admin Panel."""
    return {
        "options": dict(ADMIN_OPTION_DEFAULTS),
        "keywords": [
            {"value": keyword, "enabled": True} for keyword in DEFAULT_CUSTOM_KEYWORDS
        ],
        "file_types": default_admin_file_types(),
        "locations": [
            {"value": root_folder, "enabled": True, "kind": "root"}
        ],
        "folder_names": [
            {"value": name, "enabled": True} for name in sorted(TARGET_FOLDER_NAMES)
        ],
        "file_names": [
            {"value": name, "enabled": True} for name in sorted(TARGET_FILE_NAMES)
        ],
        "removed": {
            "keywords": [], "file_types": [], "locations": [],
            "folder_names": [], "file_names": [],
        },
    }


def normalize_admin_settings(data: dict, root_folder: str) -> dict:
    """Validates loaded Admin Panel JSON and supplies missing defaults."""
    defaults = default_admin_settings(root_folder)
    settings = {}
    list_keys = ("keywords", "file_types", "locations", "folder_names", "file_names")
    for key in list_keys:
        raw_entries = data.get(key, defaults[key])
        if not isinstance(raw_entries, list):
            raise ValueError(f"Admin setting '{key}' must be a list.")
        entries = []
        for raw_entry in raw_entries:
            if not isinstance(raw_entry, dict):
                raise ValueError(f"Admin setting '{key}' contains an invalid entry.")
            value = raw_entry.get("value")
            enabled = raw_entry.get("enabled", True)
            if not isinstance(value, str) or not value.strip() or not isinstance(enabled, bool):
                raise ValueError(f"Admin setting '{key}' contains an invalid entry.")
            explicit = raw_entry.get("explicit", False)
            if key == "file_types" and not isinstance(explicit, bool):
                raise ValueError("File-type explicit flags must be boolean.")
            entry = {"value": value.strip(), "enabled": enabled}
            if key == "file_types":
                entry["explicit"] = explicit
            if key in ("file_types", "locations"):
                kind = raw_entry.get("kind")
                if key == "file_types":
                    if kind not in ("extension", "category"):
                        raise ValueError("File-type entries require extension or category kind.")
                    entry["kind"] = kind
                    entry["value"] = (
                        normalize_admin_extension(value)
                        if kind == "extension" else value.strip().lower()
                    )
                    if not entry["value"]:
                        raise ValueError("File-type values cannot be empty.")
                    if kind == "category" and entry["value"] not in ADMIN_CATEGORIES:
                        raise ValueError(f"Unknown file-type category: {entry['value']}")
                else:
                    if kind not in ("root", "folder"):
                        raise ValueError("Location entries require root or folder kind.")
                    entry["kind"] = kind
            entries.append(entry)
        settings[key] = entries

    raw_options = data.get("options", defaults["options"])
    if not isinstance(raw_options, dict):
        raise ValueError("Admin 'options' setting must be an object.")
    options = {}
    for key, default_value in defaults["options"].items():
        value = raw_options.get(key, default_value)
        if not isinstance(value, bool):
            raise ValueError(f"Admin option '{key}' must be true or false.")
        options[key] = value
    settings["options"] = options

    roots = [entry for entry in settings["locations"] if entry["kind"] == "root"]
    settings["locations"] = [
        entry for entry in settings["locations"] if entry["kind"] != "root"
    ]
    root_entry = roots[0] if roots else {"value": root_folder, "enabled": True, "kind": "root"}
    root_entry["value"] = root_folder
    settings["locations"].insert(0, root_entry)

    raw_removed = data.get("removed", {})
    if not isinstance(raw_removed, dict):
        raise ValueError("Admin 'removed' setting must be an object.")
    removed = {}
    for key in ("keywords", "file_types", "locations", "folder_names", "file_names"):
        values = raw_removed.get(key, [])
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError(f"Admin removed setting '{key}' must be a list of strings.")
        removed[key] = sorted({value.strip() for value in values if value.strip()})
    settings["removed"] = removed
    return settings


def load_admin_settings(path: Path, root_folder: str) -> dict:
    """Loads Admin Panel settings, falling back safely if the file is invalid."""
    if not path.exists():
        return default_admin_settings(root_folder)
    try:
        return normalize_admin_settings(read_json_object(path), root_folder)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        print(f"Admin settings could not be loaded; using defaults: {error}")
        return default_admin_settings(root_folder)


def save_admin_settings(path: Path, settings: dict) -> None:
    """Persists Admin Panel settings with owner-only permissions."""
    serializable = dict(settings)
    serializable["removed"] = {
        key: sorted(values) for key, values in settings.get("removed", {}).items()
    }
    write_json_atomic(path, serializable)


def normalize_admin_profile_name(name: str) -> str:
    """Validates a safe, user-visible Admin profile name."""
    cleaned = name.strip()
    if not cleaned:
        raise ValueError("Enter a profile name before clicking Save Profile.")
    if len(cleaned) > 80 or cleaned in (".", "..") or any(char in cleaned for char in ("/", "\\", "\0")):
        raise ValueError("Profile names cannot contain slashes, null characters, or be longer than 80 characters.")
    return cleaned


def load_admin_profiles(path: Path) -> dict:
    """Loads the named Admin profile collection."""
    if not path.exists():
        return {"version": 1, "profiles": {}}
    data = read_json_object(path)
    profiles = data.get("profiles")
    if not isinstance(profiles, dict):
        raise ValueError("Admin profiles must contain a 'profiles' object.")
    return {"version": 1, "profiles": profiles}


def save_admin_profile(path: Path, name: str, settings: dict, root_folder: str) -> str:
    """Saves the current Admin selections under a validated profile name."""
    profile_name = normalize_admin_profile_name(name)
    normalized = normalize_admin_settings(settings, root_folder)
    profiles = load_admin_profiles(path)
    profiles["profiles"][profile_name] = copy.deepcopy(normalized)
    write_json_atomic(path, profiles)
    return profile_name


def admin_settings_to_config(settings: dict, current_folder: str) -> dict:
    """Translates Admin Panel entries into scanner filtering rules."""
    removed = settings.get("removed", {})
    removed_keywords = {value.casefold() for value in removed.get("keywords", [])}
    keywords = []
    seen_keywords = set()
    for entry in settings.get("keywords", []):
        value = entry["value"]
        if not entry["enabled"] or value.casefold() in removed_keywords:
            continue
        if value.casefold() not in seen_keywords:
            seen_keywords.add(value.casefold())
            keywords.append(value)

    removed_file_types = set(removed.get("file_types", []))
    normalized_removed_file_types = {
        value.lower() if value.lower() in ADMIN_CATEGORIES else normalize_admin_extension(value)
        for value in removed_file_types
    }
    file_type_rules = {
        "enabled_extensions": set(), "disabled_extensions": set(),
        "enabled_categories": set(), "disabled_categories": set(),
    }
    for entry in settings.get("file_types", []):
        value = entry["value"]
        kind = entry["kind"]
        is_removed = value in normalized_removed_file_types
        if kind == "extension":
            rule_value = admin_extension_to_file_extension(value)
            if not entry["enabled"] or is_removed:
                file_type_rules["disabled_extensions"].add(rule_value)
            elif entry.get("explicit", False):
                file_type_rules["enabled_extensions"].add(rule_value)
        else:
            if entry["enabled"] and not is_removed:
                file_type_rules["enabled_categories"].add(value)
            else:
                file_type_rules["disabled_categories"].add(value)
    for value in normalized_removed_file_types:
        if value in ADMIN_CATEGORIES:
            file_type_rules["disabled_categories"].add(value)
        else:
            file_type_rules["disabled_extensions"].add(admin_extension_to_file_extension(value))
    file_type_rules["enabled_extensions"] -= file_type_rules["disabled_extensions"]
    file_type_rules["enabled_categories"] -= file_type_rules["disabled_categories"]

    removed_folders = {value.casefold() for value in removed.get("folder_names", [])}
    removed_files = {value.casefold() for value in removed.get("file_names", [])}
    folder_states = {}
    file_states = {}
    for entry in settings.get("folder_names", []):
        value = entry["value"]
        folder_states[value.casefold()] = entry["enabled"] and value.casefold() not in removed_folders
    for entry in settings.get("file_names", []):
        value = entry["value"]
        file_states[value.casefold()] = entry["enabled"] and value.casefold() not in removed_files
    for value in removed_folders:
        folder_states[value] = False
    for value in removed_files:
        file_states[value] = False

    removed_locations = {admin_path_key(value) for value in removed.get("locations", [])}
    enabled_locations = set()
    disabled_locations = set()
    root_enabled = True
    for entry in settings.get("locations", []):
        if entry["kind"] == "root":
            root_enabled = entry["enabled"]
            continue
        path_key = admin_path_key(entry["value"])
        if entry["enabled"] and path_key not in removed_locations:
            enabled_locations.add(path_key)
        else:
            disabled_locations.add(path_key)
    disabled_locations.update(removed_locations)
    enabled_locations -= disabled_locations
    return {
        "keywords": keywords,
        "file_type_rules": file_type_rules,
        "name_rules": {"folder_states": folder_states, "file_states": file_states},
        "location_rules": {
            "root_enabled": root_enabled,
            "enabled_folders": enabled_locations,
            "disabled_folders": disabled_locations,
            "current_folder": admin_path_key(current_folder),
        },
    }


def checkpoint_path_key(path: Path) -> str:
    """Returns a stable absolute key for checkpoint file tracking."""
    return str(path.expanduser().resolve())


def checkpoint_path_for_scan(root_path: Path, configured_path: Path, fingerprint: str) -> Path:
    """Returns a root/settings-specific default checkpoint path."""
    if configured_path != DEFAULT_CHECKPOINT_SAVE_FILE:
        return configured_path
    root_hash = hashlib.sha256(
        str(root_path.expanduser().resolve()).encode("utf-8")
    ).hexdigest()[:12]
    settings_hash = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12]
    return configured_path.with_name(
        f"{configured_path.stem}_{root_hash}_{settings_hash}{configured_path.suffix}"
    )


def checkpoint_folder_key(file_path: Path, root_folder: Path) -> str:
    """Returns the top-level folder batch containing a file."""
    if file_path == root_folder or root_folder.is_file():
        return "."
    try:
        relative = file_path.relative_to(root_folder)
    except ValueError:
        return "."
    if len(relative.parts) <= 1:
        return "."
    return relative.parts[0]


def checkpoint_folder_groups(
    candidate_files: Sequence[Path], root_folder: Path
) -> Dict[str, List[Path]]:
    """Groups candidate files by their top-level scan folder."""
    groups: Dict[str, List[Path]] = {}
    for file_path in candidate_files:
        groups.setdefault(checkpoint_folder_key(file_path, root_folder), []).append(file_path)
    return groups


def checkpoint_ordered_folder_keys(groups: Dict[str, List[Path]]) -> List[str]:
    """Returns root files first, followed by sorted top-level folders."""
    return (["."] if "." in groups else []) + sorted(
        key for key in groups if key != "."
    )


def checkpoint_normalize(value):
    """Converts nested scan settings into stable JSON-compatible values."""
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {
            str(key): checkpoint_normalize(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (set, frozenset)):
        return sorted(checkpoint_normalize(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [checkpoint_normalize(item) for item in value]
    return value


def checkpoint_fingerprint(config: dict) -> str:
    """Hashes the scan settings that must match when resuming."""
    keys = (
        "keywords", "extensions", "auto_detect", "ignore_case", "random_tokens",
        "parallel", "skip_symlinks", "skip_excluded", "exclude_mega_mount",
        "mega_mode", "mega_mount_path", "include_hives", "registry_scan",
        "raw_hive_scan", "include_hidden", "file_type_rules", "name_rules",
        "location_rules",
    )
    normalized = {key: checkpoint_normalize(config.get(key)) for key in keys}
    encoded = json.dumps(normalized, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def redact_line_checkpoint_mapping(
    line_text: str, line_findings: Sequence[MatchFinding]
) -> Tuple[str, Dict[int, Tuple[int, int]]]:
    """Redacts a line and maps each original finding to its display span."""
    intervals = []
    for index, finding in enumerate(line_findings):
        start = max(0, min(finding.line_start_col, len(line_text)))
        end = max(start, min(finding.line_end_col, len(line_text)))
        if end <= start:
            continue
        if "Email" in finding.rule_name:
            label = "[REDACTED EMAIL]"
        elif "Card" in finding.rule_name or "SSN" in finding.rule_name:
            label = "[REDACTED PII]"
        elif "Keyword" in finding.rule_name:
            label = "[REDACTED KEYWORD]"
        else:
            label = "[REDACTED SECRET]"
        intervals.append((start, end, index, label))
    intervals.sort(key=lambda item: (item[0], -item[1]))
    groups = []
    for start, end, index, label in intervals:
        if groups and start <= groups[-1]["end"]:
            group = groups[-1]
            group["end"] = max(group["end"], end)
            group["indices"].append(index)
            group["labels"].add(label)
        else:
            groups.append({
                "start": start, "end": end, "indices": [index], "labels": {label}
            })
    parts = []
    mapping: Dict[int, Tuple[int, int]] = {}
    cursor = 0
    display_length = 0
    for group in groups:
        start = group["start"]
        end = group["end"]
        parts.append(line_text[cursor:start])
        display_length += start - cursor
        labels = group["labels"]
        label = next(iter(labels)) if len(labels) == 1 else "[REDACTED SENSITIVE]"
        parts.append(label)
        span = (display_length, display_length + len(label))
        for index in group["indices"]:
            mapping[index] = span
        display_length += len(label)
        cursor = end
    parts.append(line_text[cursor:])
    return "".join(parts), mapping


def summary_to_checkpoint(summary: FileScanSummary, redact_on: bool) -> dict:
    """Serializes one result, redacting saved content when requested."""
    checkpoint_redacted = redact_on or summary.checkpoint_redacted
    findings_data = []
    if checkpoint_redacted and not summary.checkpoint_redacted:
        by_line: Dict[int, List[Tuple[int, MatchFinding]]] = {}
        for index, finding in enumerate(summary.findings):
            by_line.setdefault(finding.line_number, []).append((index, finding))
        display_lines = {}
        span_mappings = {}
        for line_number, items in by_line.items():
            raw_line = items[0][1].full_line_text
            display_line, local_mapping = redact_line_checkpoint_mapping(
                raw_line, [finding for _, finding in items]
            )
            display_lines[line_number] = display_line
            span_mappings[line_number] = {
                original_index: local_mapping[local_index]
                for local_index, (original_index, _) in enumerate(items)
                if local_index in local_mapping
            }
        for index, finding in enumerate(summary.findings):
            finding_data = asdict(finding)
            finding_data["raw_secret"] = "[REDACTED]"
            finding_data["full_line_text"] = display_lines[finding.line_number]
            start, end = span_mappings[finding.line_number].get(index, (0, 0))
            finding_data["line_start_col"] = start
            finding_data["line_end_col"] = end
            findings_data.append(finding_data)
    else:
        findings_data = [asdict(finding) for finding in summary.findings]
    return {
        "file_path": summary.file_path,
        "size_bytes": summary.size_bytes,
        "findings": findings_data,
        "skipped": summary.skipped,
        "skip_reason": summary.skip_reason,
        "checkpoint_redacted": checkpoint_redacted,
    }


def finding_from_checkpoint(data: dict) -> MatchFinding:
    """Validates and restores one checkpointed finding."""
    if not isinstance(data, dict):
        raise ValueError("Checkpoint finding must be an object.")
    string_fields = (
        "file_path", "rule_name", "probability", "raw_secret", "full_line_text"
    )
    integer_fields = ("line_number", "line_start_col", "line_end_col", "global_start", "global_end")
    for field_name in string_fields:
        if not isinstance(data.get(field_name), str):
            raise ValueError(f"Checkpoint finding field '{field_name}' must be text.")
    for field_name in integer_fields:
        if type(data.get(field_name)) is not int:
            raise ValueError(f"Checkpoint finding field '{field_name}' must be an integer.")
    finding = MatchFinding(**{field_name: data[field_name] for field_name in string_fields + integer_fields})
    if finding.line_number < 1 or finding.line_start_col < 0 or finding.line_end_col < 0:
        raise ValueError("Checkpoint finding contains invalid positions.")
    if finding.probability not in PROBABILITY_RANK:
        raise ValueError("Checkpoint finding contains an invalid probability.")
    return finding


def checkpoint_is_redacted(summary: FileScanSummary) -> bool:
    """Returns True only when checkpoint findings have valid redaction markers."""
    if not getattr(summary, "checkpoint_redacted", False):
        return False
    for finding in summary.findings:
        if finding.raw_secret != "[REDACTED]":
            return False
        line_text = finding.full_line_text
        start = max(0, min(finding.line_start_col, len(line_text)))
        end = max(start, min(finding.line_end_col, len(line_text)))
        if end <= start:
            return False
        span_text = line_text[start:end]
        if not (span_text.startswith("[REDACTED") and span_text.endswith("]")):
            return False
    return True


def summary_from_checkpoint(data: dict) -> FileScanSummary:
    """Validates and restores one checkpointed file summary."""
    if not isinstance(data, dict):
        raise ValueError("Checkpoint result must be an object.")
    if not isinstance(data.get("file_path"), str):
        raise ValueError("Checkpoint result file_path must be text.")
    if type(data.get("size_bytes", 0)) is not int or data.get("size_bytes", 0) < 0:
        raise ValueError("Checkpoint result size_bytes must be a non-negative integer.")
    for field_name in ("skipped", "checkpoint_redacted"):
        if not isinstance(data.get(field_name, False), bool):
            raise ValueError(f"Checkpoint result field '{field_name}' must be true or false.")
    if not isinstance(data.get("skip_reason", ""), str):
        raise ValueError("Checkpoint result skip_reason must be text.")
    findings_data = data.get("findings", [])
    if not isinstance(findings_data, list):
        raise ValueError("Checkpoint result findings must be a list.")
    summary = FileScanSummary(
        file_path=data["file_path"],
        size_bytes=data.get("size_bytes", 0),
        findings=[finding_from_checkpoint(item) for item in findings_data],
        skipped=data.get("skipped", False),
        skip_reason=data.get("skip_reason", ""),
        checkpoint_redacted=data.get("checkpoint_redacted", False),
    )
    if summary.checkpoint_redacted and not checkpoint_is_redacted(summary):
        raise ValueError("Checkpoint marked redacted but contains unredacted findings.")
    return summary


def make_checkpoint_payload(
    root_path: Path, fingerprint: str, completed_folders: set, completed_files: set,
    results: Sequence[FileScanSummary], redact_on: bool, complete: bool
) -> dict:
    """Builds the JSON-serializable checkpoint payload."""
    return {
        "version": 1,
        "root": str(root_path.expanduser().resolve()),
        "fingerprint": fingerprint,
        "completed_folders": sorted(completed_folders),
        "completed_files": sorted(completed_files),
        "results": [summary_to_checkpoint(summary, redact_on) for summary in results],
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "complete": complete,
    }


def read_checkpoint(path: Path, root_path: Path, fingerprint: str) -> dict:
    """Reads and validates a checkpoint for the same root and settings."""
    data = read_json_object(path)
    if data.get("version") != 1:
        raise ValueError("Unsupported checkpoint version.")
    if data.get("root") != str(root_path.expanduser().resolve()):
        raise ValueError("This checkpoint belongs to a different scan folder.")
    if data.get("fingerprint") != fingerprint:
        raise ValueError("Scan settings changed. Start a new scan or use the original settings.")
    for field_name in ("completed_folders", "completed_files"):
        value = data.get(field_name, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"Checkpoint field '{field_name}' must be a list of paths.")
    results_data = data.get("results", [])
    if not isinstance(results_data, list):
        raise ValueError("Checkpoint results must be a list.")
    complete = data.get("complete", False)
    if not isinstance(complete, bool):
        raise ValueError("Checkpoint complete field must be true or false.")
    return {
        "results": [summary_from_checkpoint(item) for item in results_data],
        "completed_folders": set(data.get("completed_folders", [])),
        "completed_files": {
            checkpoint_path_key(Path(item)) for item in data.get("completed_files", [])
        },
        "complete": complete,
    }


def normalize_filter_preset(data: dict) -> dict:
    """Validates and normalizes saved result-filter settings."""
    if not isinstance(data, dict):
        raise ValueError("Filter preset must contain a JSON object.")
    normalized = {}
    for key in ("med_high_only", "red_team", "blue_team", "hidden_files"):
        value = data.get(key, False)
        if not isinstance(value, bool):
            raise ValueError(f"Filter preset field '{key}' must be true or false.")
        normalized[key] = value
    if normalized["red_team"] and normalized["blue_team"]:
        raise ValueError("Red Team and Blue Team cannot both be enabled.")
    return normalized


def compile_all_rules(ignore_case: bool) -> List[dict]:
    """Pre-compiles all detection regex patterns once for fast scanning."""
    flags = re.IGNORECASE if ignore_case else 0
    compiled = []
    for rule in DETECTION_RULES:
        entry = dict(rule)
        entry["compiled"] = re.compile(rule["pattern"], flags)
        compiled.append(entry)
    return compiled


# ==================================================================
# SAFE INTERVAL-MERGING REDACTION ENGINE
# ==================================================================


def toggle_state_text(is_on: bool) -> str:
    """Returns the visible ON/OFF and TRUE/FALSE state for a toggle."""
    return "ON (TRUE)" if is_on else "OFF (FALSE)"


def scan_indicator_text(scan_in_progress: bool, reduced_motion: bool, tick: int) -> str:
    """Returns scan-button text with an optional reduced-motion-aware pulse."""
    if not scan_in_progress:
        return "Start Scan"
    if reduced_motion:
        return "Scanning…"
    return "Scanning…" if tick % 2 else "Scanning… ·"


def build_context_excerpt(
    text: str, start: int, end: int, context_size: int = 30
) -> Tuple[str, Tuple[int, int]]:
    """Returns an excerpt with context around a finding and its adjusted span."""
    start = max(0, min(start, len(text)))
    end = max(start, min(end, len(text)))
    context_start = max(0, start - context_size)
    context_end = min(len(text), end + context_size)
    prefix = "..." if context_start > 0 else ""
    suffix = "..." if context_end < len(text) else ""
    excerpt = prefix + text[context_start:context_end] + suffix
    excerpt_start = len(prefix) + start - context_start
    excerpt_end = len(prefix) + end - context_start
    return excerpt, (excerpt_start, excerpt_end)


def redact_line_with_spans(
    line_text: str, line_findings: Sequence[MatchFinding], redact_on: bool
) -> Tuple[str, List[Tuple[int, int, str]]]:
    """Returns the display line and (start, end, probability) highlight spans."""
    line_len = len(line_text)
    if not redact_on or not line_findings:
        spans = []
        for finding in line_findings:
            start = max(0, min(finding.line_start_col, line_len))
            end = max(start, min(finding.line_end_col, line_len))
            if end > start:
                spans.append((start, end, finding.probability))
        return line_text, spans
    intervals: List[Tuple[int, int, str, str]] = []
    for finding in line_findings:
        start = max(0, min(finding.line_start_col, line_len))
        end = max(start, min(finding.line_end_col, line_len))
        if end > start:
            if "Email" in finding.rule_name:
                label = "[REDACTED EMAIL]"
            elif "Card" in finding.rule_name or "SSN" in finding.rule_name:
                label = "[REDACTED PII]"
            elif "Keyword" in finding.rule_name:
                label = "[REDACTED KEYWORD]"
            else:
                label = "[REDACTED SECRET]"
            intervals.append((start, end, label, finding.probability))
    if not intervals:
        return line_text, []
    intervals.sort(key=lambda item: (item[0], -item[1]))
    merged: List[Tuple[int, int, str, str]] = [intervals[0]]
    for cur_start, cur_end, cur_label, cur_prob in intervals[1:]:
        prev_start, prev_end, prev_label, prev_prob = merged[-1]
        if cur_start <= prev_end:
            combined_label = prev_label if prev_label == cur_label else "[REDACTED SENSITIVE]"
            if PROBABILITY_RANK.get(cur_prob, 0) > PROBABILITY_RANK.get(prev_prob, 0):
                prev_prob = cur_prob
            merged[-1] = (prev_start, max(prev_end, cur_end), combined_label, prev_prob)
        else:
            merged.append((cur_start, cur_end, cur_label, cur_prob))
    parts: List[str] = []
    spans: List[Tuple[int, int, str]] = []
    cursor = 0
    display_len = 0
    for start, end, label, probability in merged:
        parts.append(line_text[cursor:start])
        display_len += start - cursor
        parts.append(label)
        spans.append((display_len, display_len + len(label), probability))
        display_len += len(label)
        cursor = end
    parts.append(line_text[cursor:])
    return "".join(parts), spans


def redact_line_safely(line_text: str, line_findings: Sequence[MatchFinding], redact_on: bool) -> str:
    """Replaces every matched span on a line with '[REDACTED ...]'."""
    display_text, _ = redact_line_with_spans(line_text, line_findings, redact_on)
    return display_text


# ==================================================================
# FILE & TEXT SCANNING ENGINE
# ==================================================================


def scan_builtin_rules(
    full_text: str,
    file_path_str: str,
    compiled_rules: List[dict],
    line_starts: List[int],
    covered_spans: List[Tuple[int, int]]
) -> List[MatchFinding]:
    """Finds built-in secret, username, email, phone, SSN, and card rules."""
    findings: List[MatchFinding] = []
    for rule in compiled_rules:
        group_idx = rule.get("group", 0)
        for match in rule["compiled"].finditer(full_text):
            try:
                matched_val = match.group(group_idx)
            except IndexError:
                continue
            if not matched_val:
                continue
            validator = rule.get("validator")
            if validator == "luhn" and not passes_luhn_credit_card_check(matched_val):
                continue
            if validator == "ssn" and not is_valid_ssn_format(matched_val):
                continue
            if validator == "phone" and not is_plausible_phone_number(matched_val):
                continue
            g_start, g_end = match.span(group_idx)
            line_num, col_start = index_to_line_and_column(line_starts, g_start)
            line_str = extract_single_line(full_text, line_starts, line_num)
            col_end = min(col_start + len(matched_val), len(line_str))
            findings.append(MatchFinding(
                file_path=file_path_str,
                line_number=line_num,
                line_start_col=col_start,
                line_end_col=col_end,
                rule_name=rule["id"],
                probability=rule["probability"],
                raw_secret=matched_val,
                full_line_text=line_str,
                global_start=g_start,
                global_end=g_end
            ))
            covered_spans.append((g_start, g_end))
    return findings


def scan_custom_keywords(
    full_text: str,
    file_path_str: str,
    custom_keywords: Sequence[str],
    ignore_case: bool,
    line_starts: List[int],
    covered_spans: List[Tuple[int, int]]
) -> List[MatchFinding]:
    """Finds whole-word custom keywords followed by an assignment and value."""
    findings: List[MatchFinding] = []
    kw_flags = re.IGNORECASE if ignore_case else 0
    for keyword in custom_keywords:
        if not keyword:
            continue
        kw_pattern = re.compile(
            r"(?<!\w)" + re.escape(keyword) + r"(?!\w)\s*[:=]\s*['\"]?([^\s'\",;#]{2,})['\"]?",
            kw_flags
        )
        for match in kw_pattern.finditer(full_text):
            g_start, g_end = match.span(1)
            if any(g_start < end and start < g_end for start, end in covered_spans):
                continue
            matched_val = match.group(1)
            line_num, col_start = index_to_line_and_column(line_starts, g_start)
            line_str = extract_single_line(full_text, line_starts, line_num)
            col_end = min(col_start + len(matched_val), len(line_str))
            findings.append(MatchFinding(
                file_path=file_path_str,
                line_number=line_num,
                line_start_col=col_start,
                line_end_col=col_end,
                rule_name=f"Keyword ({keyword})",
                probability="MEDIUM",
                raw_secret=matched_val,
                full_line_text=line_str,
                global_start=g_start,
                global_end=g_end
            ))
            covered_spans.append((g_start, g_end))
    return findings


def scan_random_tokens(
    full_text: str,
    file_path_str: str,
    line_starts: List[int],
    covered_spans: List[Tuple[int, int]]
) -> List[MatchFinding]:
    """Finds high-entropy random-looking tokens not already covered by another rule."""
    findings: List[MatchFinding] = []
    for match in RANDOM_TOKEN_PATTERN.finditer(full_text):
        token_str = match.group(0)
        if len(token_str) > MAX_TOKEN_LENGTH:
            continue
        if not (any(char.isdigit() for char in token_str) and any(char.isalpha() for char in token_str)):
            continue
        if calculate_randomness_entropy(token_str) < ENTROPY_THRESHOLD:
            continue
        g_start, g_end = match.span()
        if any(g_start < end and start < g_end for start, end in covered_spans):
            continue
        line_num, col_start = index_to_line_and_column(line_starts, g_start)
        line_str = extract_single_line(full_text, line_starts, line_num)
        col_end = min(col_start + len(token_str), len(line_str))
        findings.append(MatchFinding(
            file_path=file_path_str,
            line_number=line_num,
            line_start_col=col_start,
            line_end_col=col_end,
            rule_name="High-Entropy Random Token",
            probability="MEDIUM",
            raw_secret=token_str,
            full_line_text=line_str,
            global_start=g_start,
            global_end=g_end
        ))
        covered_spans.append((g_start, g_end))
    return findings


def scan_text_content(
    full_text: str,
    file_path_str: str,
    compiled_rules: List[dict],
    custom_keywords: Sequence[str],
    auto_detect_on: bool,
    ignore_case: bool,
    random_tokens_on: bool
) -> List[MatchFinding]:
    """Scans decoded text for rules, prefixed keywords, and random tokens."""
    line_starts = get_line_start_positions(full_text)
    covered_spans: List[Tuple[int, int]] = []
    findings: List[MatchFinding] = []
    if auto_detect_on:
        findings.extend(scan_builtin_rules(
            full_text, file_path_str, compiled_rules, line_starts, covered_spans
        ))
    findings.extend(scan_custom_keywords(
        full_text, file_path_str, custom_keywords, ignore_case, line_starts, covered_spans
    ))
    if auto_detect_on and random_tokens_on:
        findings.extend(scan_random_tokens(full_text, file_path_str, line_starts, covered_spans))
    findings = [finding for finding in findings if finding.raw_secret not in ALLOWED_EXACT_VALUES]
    findings.sort(key=lambda finding: (finding.line_number, finding.line_start_col, -PROBABILITY_RANK.get(finding.probability, 0)))
    return findings


def is_binary_data(raw_bytes: bytes) -> bool:
    """Checks for null bytes or high control-character density to skip binary files."""
    sample = raw_bytes[:8192]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    control_chars = sum(1 for byte in sample if byte < 32 and byte not in (9, 10, 13))
    return (control_chars / len(sample)) > BINARY_CONTROL_CHAR_RATIO


def scan_single_file_safely(
    file_path: Path,
    compiled_rules: List[dict],
    custom_keywords: Sequence[str],
    auto_detect_on: bool,
    ignore_case: bool,
    random_tokens_on: bool,
    registry_scan: bool = False,
    raw_hive_scan: bool = False
) -> FileScanSummary:
    """Reads and scans one file safely, handling rclone/network timeouts gracefully."""
    max_bytes = MAXIMUM_FILE_SIZE_MB * 1024 * 1024
    try:
        file_size = file_path.stat().st_size
        if file_size > max_bytes:
            return FileScanSummary(str(file_path), file_size, [], True, "Exceeds size limit")
        raw_bytes = file_path.read_bytes()
    except (OSError, TimeoutError) as error:
        return FileScanSummary(str(file_path), 0, [], True, f"Read skipped: {error}")
    if is_hive_file(file_path):
        if registry_scan:
            return scan_registry_hive(
                file_path, compiled_rules, custom_keywords,
                auto_detect_on, ignore_case, random_tokens_on
            )
        if raw_hive_scan:
            decoded_text = raw_bytes.decode("utf-8", errors="replace")
            try:
                findings = scan_text_content(
                    decoded_text, str(file_path), compiled_rules, custom_keywords,
                    auto_detect_on, ignore_case, random_tokens_on
                )
                return FileScanSummary(str(file_path), file_size, findings, False, "")
            except Exception as error:
                return FileScanSummary(str(file_path), file_size, [], True, f"Scan error: {error}")
        return FileScanSummary(str(file_path), file_size, [], True, "Hive scanning disabled")
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded_text = raw_bytes.decode("utf-16", errors="replace")
        except UnicodeError:
            return FileScanSummary(str(file_path), file_size, [], True, "Unreadable UTF-16")
    elif is_binary_data(raw_bytes):
        return FileScanSummary(str(file_path), file_size, [], True, "Binary file skipped")
    else:
        decoded_text = raw_bytes.decode("utf-8", errors="replace")
    try:
        findings = scan_text_content(
            decoded_text,
            str(file_path),
            compiled_rules,
            custom_keywords,
            auto_detect_on,
            ignore_case,
            random_tokens_on
        )
        return FileScanSummary(str(file_path), file_size, findings, False, "")
    except Exception as error:  # noqa: BLE001
        return FileScanSummary(str(file_path), file_size, [], True, f"Scan error: {error}")


def get_file_extension(filename: str) -> str:
    """Returns a lowercase extension, including for single-dot dotfiles like .env."""
    extension = os.path.splitext(filename)[1].lower()
    if not extension and filename.startswith("."):
        return filename.lower()
    return extension


def filename_matches_extension(filename: str, extension: str) -> bool:
    """Matches a complete extension suffix, including multi-part extensions."""
    normalized_extension = extension.lower()
    if not normalized_extension:
        return False
    if not normalized_extension.startswith("."):
        normalized_extension = "." + normalized_extension
    return filename.lower().endswith(normalized_extension)


def is_hive_file(file_path: Path) -> bool:
    """Returns True if the file looks like a Windows Registry hive or log."""
    return (
        file_path.name.upper() in HIVE_FILENAMES_UPPER
        or get_file_extension(file_path.name) in HIVE_EXTENSIONS
    )


def file_matches_scan_filters(
    filename: str, allowed_extensions: Optional[set], include_hives: bool, include_hidden: bool,
    force_include: bool = False, file_type_rules: Optional[dict] = None
) -> bool:
    """Applies shared filters and optional per-file-type Admin Panel rules."""
    if not include_hidden and filename.startswith("."):
        return False
    extension = get_file_extension(filename)
    is_hive = is_hive_file(Path(filename))
    if is_hive and not include_hives:
        return False
    if force_include:
        return True
    rules = file_type_rules or {}
    disabled_extensions = rules.get("disabled_extensions", set())
    enabled_extensions = rules.get("enabled_extensions", set())
    disabled_categories = rules.get("disabled_categories", set())
    enabled_categories = rules.get("enabled_categories", set())
    if any(filename_matches_extension(filename, rule) for rule in disabled_extensions):
        return False
    if filename.startswith(".") and "hidden" in disabled_categories:
        return False
    if not extension and "no_extension" in disabled_categories:
        return False
    if is_hive and "hives" in disabled_categories:
        return False
    extension_enabled = any(
        filename_matches_extension(filename, rule) for rule in enabled_extensions
    )
    if (
        "text" in disabled_categories and extension in ADMIN_COMMON_TEXT_EXTENSIONS
        and extension not in IGNORED_BINARY_EXTENSIONS and not is_hive and not extension_enabled
    ):
        return False
    binary_category_enabled = "binary" in enabled_categories
    if (
        extension in IGNORED_BINARY_EXTENSIONS and not extension_enabled
        and not binary_category_enabled and not (include_hives and is_hive)
    ):
        return False
    if allowed_extensions is not None and not any(
        filename_matches_extension(filename, rule) for rule in allowed_extensions
    ):
        return False
    return True


def is_target_folder_path(
    folder_path: Path, root_folder: Path, folder_states: Optional[Dict[str, bool]] = None
) -> bool:
    """Returns whether a folder is at or below an explicitly targeted folder."""
    try:
        relative_parts = folder_path.relative_to(root_folder).parts
    except ValueError:
        return False
    parts = (root_folder.name,) + relative_parts
    if folder_states is not None:
        for part in parts:
            state = folder_states.get(part.casefold())
            if state is False:
                return False
            if state is True:
                return True
    return any(part.casefold() in TARGET_FOLDER_NAMES_CASEFOLD for part in parts)


def scan_registry_hive(
    file_path: Path,
    compiled_rules: List[dict],
    custom_keywords: Sequence[str],
    auto_detect_on: bool,
    ignore_case: bool,
    random_tokens_on: bool
) -> FileScanSummary:
    """Parses a Registry hive and scans key/value data for sensitive content."""
    if Registry is None:
        return FileScanSummary(str(file_path), 0, [], True, "Install python-registry to parse hives")
    try:
        registry = Registry.Registry(str(file_path))
    except Exception as error:
        return FileScanSummary(str(file_path), 0, [], True, f"Hive parse error: {error}")
    findings: List[MatchFinding] = []
    line_number = 0
    stack = [registry.root()]
    while stack:
        key = stack.pop()
        try:
            stack.extend(key.subkeys())
        except Exception:
            pass
        for value in key.values():
            try:
                data = value.value()
                if isinstance(data, bytes):
                    data = data.decode("utf-8", errors="replace")
                line = f"{key.path()}\\{value.name()} = {data}"
            except Exception:
                continue
            line_number += 1
            for finding in scan_text_content(
                line, str(file_path), compiled_rules, custom_keywords,
                auto_detect_on, ignore_case, random_tokens_on
            ):
                finding.line_number = line_number
                finding.full_line_text = line
                findings.append(finding)
    return FileScanSummary(str(file_path), file_path.stat().st_size, findings, False, "")


def path_in_any_folder(candidate_path: Path, folders: Sequence[Path]) -> bool:
    """Returns whether a path is inside any of the supplied folders."""
    return any(is_path_inside_folder(candidate_path, folder) for folder in folders)


def gather_candidate_files(
    root_folder: Path,
    allowed_extensions: Optional[set],
    skip_symlinks: bool,
    skip_excluded_folders: bool,
    exclude_mega_mount: bool,
    mega_mount_path: Path,
    stop_event: threading.Event,
    include_hives: bool = False,
    include_hidden: bool = True,
    folder_keywords: Sequence[str] = (),
    scope_root: Optional[Path] = None,
    file_type_rules: Optional[dict] = None,
    name_rules: Optional[dict] = None,
    location_rules: Optional[dict] = None
) -> List[Path]:
    """Walks the folder tree safely without following links outside the active scope."""
    if scope_root is None:
        scope_root = root_folder.parent if root_folder.is_file() else root_folder
    else:
        scope_root = scope_root.expanduser()
    name_rules = name_rules or {}
    folder_states = name_rules.get("folder_states")
    file_states = name_rules.get("file_states", {})
    if location_rules is not None and not location_rules.get("root_enabled", True):
        return []
    enabled_locations = (
        [Path(value) for value in location_rules.get("enabled_folders", set())]
        if location_rules else []
    )
    disabled_locations = (
        [Path(value) for value in location_rules.get("disabled_folders", set())]
        if location_rules else []
    )
    if not include_hidden and root_folder.name.startswith("."):
        return []
    if root_folder.is_file():
        if not is_path_inside_folder(root_folder, scope_root):
            return []
        if exclude_mega_mount and is_path_inside_folder(root_folder, mega_mount_path):
            return []
        if skip_symlinks and root_folder.is_symlink():
            return []
        if path_in_any_folder(root_folder, disabled_locations):
            return []
        file_state = file_states.get(root_folder.name.casefold())
        if file_state is False:
            return []
        matches_target_file = file_state is True or (
            file_state is None and root_folder.name.casefold() in TARGET_FILE_NAMES_CASEFOLD
        )
        force_include = matches_target_file or path_in_any_folder(root_folder, enabled_locations)
        if not file_matches_scan_filters(
            root_folder.name, allowed_extensions, include_hives, include_hidden,
            force_include=force_include, file_type_rules=file_type_rules
        ):
            return []
        return [root_folder]
    if not is_path_inside_folder(root_folder, scope_root):
        return []
    if path_in_any_folder(root_folder, disabled_locations):
        return []
    candidate_files: List[Path] = []
    visited_real_paths = set()
    for current_root, dirs, files in os.walk(root_folder, followlinks=not skip_symlinks):
        if stop_event.is_set():
            break
        current_root_path = Path(current_root)
        if not is_path_inside_folder(current_root_path, scope_root):
            dirs[:] = []
            continue
        if exclude_mega_mount and is_path_inside_folder(current_root_path, mega_mount_path):
            dirs[:] = []
            continue
        if path_in_any_folder(current_root_path, disabled_locations):
            dirs[:] = []
            continue
        try:
            real_dir = os.path.realpath(current_root)
        except OSError:
            real_dir = current_root
        if real_dir in visited_real_paths:
            dirs[:] = []
            continue
        visited_real_paths.add(real_dir)
        kept_dirs = []
        for folder_name in dirs:
            folder_path = current_root_path / folder_name
            if not is_path_inside_folder(folder_path, scope_root):
                continue
            if path_in_any_folder(folder_path, disabled_locations):
                continue
            folder_state = folder_states.get(folder_name.casefold()) if folder_states is not None else None
            if folder_state is False:
                continue
            is_hidden = folder_name.startswith(".")
            matches_folder_keyword = any(
                keyword and keyword.lower() in folder_name.lower()
                for keyword in folder_keywords
            )
            if not include_hidden and is_hidden:
                continue
            in_target_folder = (
                is_target_folder_path(folder_path, root_folder, folder_states)
                or path_in_any_folder(folder_path, enabled_locations)
            )
            if (
                skip_excluded_folders and folder_name in EXCLUDED_FOLDER_NAMES
                and not matches_folder_keyword and not in_target_folder
            ):
                continue
            if exclude_mega_mount and is_path_inside_folder(folder_path, mega_mount_path):
                continue
            kept_dirs.append(folder_name)
        dirs[:] = kept_dirs
        for filename in files:
            full_path = current_root_path / filename
            if not is_path_inside_folder(full_path, scope_root):
                continue
            if exclude_mega_mount and is_path_inside_folder(full_path, mega_mount_path):
                continue
            if skip_symlinks and full_path.is_symlink():
                continue
            if path_in_any_folder(full_path, disabled_locations):
                continue
            file_state = file_states.get(filename.casefold())
            if file_state is False:
                continue
            in_target_folder = (
                is_target_folder_path(full_path.parent, root_folder, folder_states)
                or path_in_any_folder(full_path.parent, enabled_locations)
                or path_in_any_folder(full_path, enabled_locations)
            )
            matches_target_file = file_state is True or (
                file_state is None and filename.casefold() in TARGET_FILE_NAMES_CASEFOLD
            )
            if not file_matches_scan_filters(
                filename, allowed_extensions, include_hives, include_hidden,
                force_include=in_target_folder or matches_target_file,
                file_type_rules=file_type_rules
            ):
                continue
            candidate_files.append(full_path)
    return candidate_files


# ==================================================================
# GRAPHICAL USER INTERFACE (TKINTER DESKTOP WINDOW)
# ==================================================================

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    print("Tkinter is missing. Install it on Ubuntu with: sudo apt update && sudo apt install -y python3-tk")
    sys.exit(1)


class ScopedFolderBrowserDialog(tk.Toplevel):
    """
    A scoped folder/file browser dialog that strictly shows ONLY folders and files
    inside MEGA when in MEGA Mode, or ONLY local folders/files (hiding MEGA)
    when in Local Drive Only mode.
    """

    def __init__(self, parent: tk.Tk, mega_mode: bool, mega_path: Path, local_root: Path, initial_dir: str, dark_mode: bool = False) -> None:
        super().__init__(parent)
        theme = DARK_THEME if dark_mode else LIGHT_THEME
        self.configure(bg=theme["bg"])
        self.mega_mode = mega_mode
        self.mega_path = mega_path.expanduser()
        self.local_root = local_root.expanduser()
        self.selected_folder: Optional[str] = None
        mode_label = "MEGA Cloud Drive Only" if mega_mode else "Local Drive Only (MEGA Hidden)"
        self.title(f"Select Folder or File — {mode_label}")
        self.geometry("700x500")
        self.minsize(540, 400)
        self.transient(parent)
        self.grab_set()
        start_path = Path(initial_dir).expanduser() if initial_dir else (self.mega_path if mega_mode else self.local_root)
        if start_path.is_file():
            start_path = start_path.parent
        scope_root = self.mega_path if mega_mode else self.local_root
        if (
            not is_path_in_allowed_scope(start_path, mega_mode, self.mega_path, self.local_root)
            or not start_path.exists()
        ):
            start_path = scope_root
        self.current_path = start_path
        self.scope_root = scope_root
        nav = tk.Frame(self, padx=10, pady=8, bg=theme["bg"])
        nav.pack(side="top", fill="x")
        self.up_btn = tk.Button(
            nav, text="Up One Folder", command=self.go_up_folder,
            bg=theme["btn_bg"], fg=theme["btn_fg"]
        )
        self.up_btn.pack(side="left")
        self.path_lbl = tk.Label(
            nav, text=str(self.current_path), anchor="w", padx=10,
            font=DESIGN_TOKENS["font_mono"], bg=theme["bg"], fg=theme["text"]
        )
        self.path_lbl.pack(side="left", fill="x", expand=True)
        list_frame = tk.Frame(self, padx=10, pady=4, bg=theme["bg"])
        list_frame.pack(side="top", fill="both", expand=True)
        self.listbox = tk.Listbox(
            list_frame, font=DESIGN_TOKENS["font_body"], bg=theme["entry_bg"], fg=theme["text"],
            selectbackground=theme["tree_sel"], selectforeground=theme["text"]
        )
        self.listbox.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
        scroll.pack(side="right", fill="y")
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.bind("<Double-1>", self.on_item_double_click)
        bottom = tk.Frame(self, padx=10, pady=10, bg=theme["bg"])
        bottom.pack(side="bottom", fill="x")
        info = tk.Label(
            bottom,
            text="Double-click a [FOLDER] to enter it, or click 'Select Folder / File' to scan.",
            fg=theme["metal"], bg=theme["bg"]
        )
        info.pack(side="left")
        cancel_btn = tk.Button(
            bottom, text="Cancel", width=10, command=self.destroy,
            bg=theme["btn_bg"], fg=theme["btn_fg"]
        )
        cancel_btn.pack(side="right", padx=(6, 0))
        select_btn = tk.Button(
            bottom, text="Select Folder / File", width=20,
            bg=theme["scan_bg"], fg="white", font=DESIGN_TOKENS["font_bold"],
            command=self.confirm_selection
        )
        select_btn.pack(side="right")
        self.populate_directory_listing()

    def populate_directory_listing(self) -> None:
        self.listbox.delete(0, "end")
        self.path_lbl.config(text=str(self.current_path))
        if self.current_path.resolve() == self.scope_root.resolve():
            self.up_btn.config(state="disabled")
        else:
            self.up_btn.config(state="normal")
        if not self.current_path.exists():
            self.listbox.insert("end", f"(Folder not found: {self.current_path})")
            return
        try:
            entries = sorted(self.current_path.iterdir(), key=lambda entry: (not entry.is_dir(), entry.name.lower()))
        except OSError as error:
            self.listbox.insert("end", f"(Cannot read folder: {error})")
            return
        for entry in entries:
            if not is_path_in_allowed_scope(entry, self.mega_mode, self.mega_path, self.local_root):
                continue
            if entry.is_dir():
                self.listbox.insert("end", f"[FOLDER]  {entry.name}")
            else:
                self.listbox.insert("end", f"[FILE]    {entry.name}")

    def go_up_folder(self) -> None:
        parent = self.current_path.parent
        if not is_path_in_allowed_scope(parent, self.mega_mode, self.mega_path, self.local_root):
            return
        self.current_path = parent
        self.populate_directory_listing()

    def on_item_double_click(self, _event=None) -> None:
        sel = self.listbox.curselection()
        if not sel:
            return
        item_text = self.listbox.get(sel[0])
        if item_text.startswith("[FOLDER]  "):
            folder_name = item_text[len("[FOLDER]  "):]
            next_path = self.current_path / folder_name
            if not is_path_in_allowed_scope(next_path, self.mega_mode, self.mega_path, self.local_root):
                return
            self.current_path = next_path
            self.populate_directory_listing()
        elif item_text.startswith("[FILE]    "):
            file_name = item_text[len("[FILE]    "):]
            selected_path = self.current_path / file_name
            if not is_path_in_allowed_scope(selected_path, self.mega_mode, self.mega_path, self.local_root):
                return
            self.selected_folder = str(selected_path)
            self.destroy()

    def confirm_selection(self) -> None:
        selected_path = self.current_path
        sel = self.listbox.curselection()
        if sel:
            item_text = self.listbox.get(sel[0])
            if item_text.startswith("[FOLDER]  "):
                selected_path = self.current_path / item_text[len("[FOLDER]  "):]
            elif item_text.startswith("[FILE]    "):
                selected_path = self.current_path / item_text[len("[FILE]    "):]
        if not is_path_in_allowed_scope(selected_path, self.mega_mode, self.mega_path, self.local_root):
            messagebox.showwarning(
                "Outside Allowed Scope",
                "The selected item is outside the active storage scope."
            )
            return
        self.selected_folder = str(selected_path)
        self.destroy()


class AdminPanelDialog(tk.Toplevel):
    """Persistent controls for scan options, file types, keywords, and paths."""

    def __init__(self, parent: tk.Tk, app: "MegaSensitiveHunterApp") -> None:
        super().__init__(parent)
        self.app = app
        self.theme = DARK_THEME if app.dark_mode_var.get() else LIGHT_THEME
        self.title("Admin Panel — Sensitive Data Hunter v3.10")
        self.geometry("920x720")
        self.minsize(720, 540)
        self.transient(parent)
        self.configure(bg=self.theme["bg"])
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.row_statuses = []
        self.settings = copy.deepcopy(app.admin_settings)
        self.dirty = False
        self.profile_var = tk.StringVar()
        self.option_bindings = []
        self.initialize_option_bindings()
        self.main = tk.Frame(self, bg=self.theme["bg"], padx=10, pady=10)
        self.main.pack(side="top", fill="both", expand=True)
        header = tk.Label(
            self.main,
            text="Admin Panel — changes are staged until you click Save or Save Profile",
            bg=self.theme["bg"], fg=self.theme["text"], font=DESIGN_TOKENS["font_bold"],
            anchor="w", justify="left"
        )
        header.pack(side="top", fill="x", pady=(0, 8))
        self.body = tk.Frame(self.main, bg=self.theme["bg"])
        self.body.pack(side="top", fill="both", expand=True)
        button_bar = tk.Frame(self.main, bg=self.theme["bg"])
        button_bar.pack(side="bottom", fill="x", pady=(8, 0))
        tk.Label(
            button_bar, text="Profile name:", bg=self.theme["bg"], fg=self.theme["text"]
        ).pack(side="left")
        tk.Entry(button_bar, textvariable=self.profile_var, width=20).pack(side="left", padx=(4, 6))
        tk.Button(button_bar, text="Save Profile", command=self.save_profile, width=14).pack(side="left")
        tk.Button(button_bar, text="Save", command=self.save, width=10).pack(side="left", padx=(6, 0))
        tk.Button(button_bar, text="Close", command=self.close, width=10).pack(side="right")
        status = tk.Label(
            self.main, textvariable=app.admin_status_var, anchor="w",
            bg=self.theme["status_bg"], fg=self.theme["text"], padx=6, pady=5
        )
        status.pack(side="bottom", fill="x")
        self.build_notebook()

    def initialize_option_bindings(self) -> None:
        """Creates draft switches without changing the main window variables."""
        specs = [(
            "0", "0. Storage Scope: MEGA Cloud Drive Only",
            self.app.mega_mode_var, self.app.on_storage_mode_switched, True,
        )]
        for label, variable, command in self.app.feature_toggle_entries():
            specs.append((label.split(".", 1)[0], label, variable, command, False))
        for key, label, variable, command, is_storage in specs:
            self.settings.setdefault("options", {})[key] = bool(variable.get())
            is_dry_run = key == "10"
            self.option_bindings.append({
                "key": key, "label": label, "variable": variable,
                "draft_variable": variable if is_dry_run else tk.BooleanVar(value=variable.get()),
                "command": command, "storage": is_storage, "direct": is_dry_run,
            })

    def settings_changed(self, sync_keywords: bool = False) -> None:
        """Marks the draft as unsaved without writing any file."""
        self.dirty = True
        self.app.admin_status_var.set("Unsaved Admin changes — click Save or Save Profile.")

    def option_changed(self, binding: dict) -> None:
        """Stores an option change in the draft only."""
        self.settings.setdefault("options", {})[binding["key"]] = bool(
            binding["draft_variable"].get()
        )
        self.settings_changed()

    def sync_option_settings(self) -> None:
        """Copies draft switch values into the draft settings object."""
        for binding in self.option_bindings:
            self.settings.setdefault("options", {})[binding["key"]] = bool(
                binding["draft_variable"].get()
            )

    def dry_run_blocks_save(self) -> bool:
        """Prevents Admin writes and applies while Dry Run is active."""
        dry_run_var = getattr(self.app, "dry_run_var", None)
        if dry_run_var is None or not dry_run_var.get():
            return False
        self.app.admin_status_var.set("DRY RUN is ON: Admin changes were not saved or applied.")
        messagebox.showinfo(
            "Dry Run",
            "DRY RUN is ON: Admin changes were not saved or applied. Turn Dry Run OFF to save them."
        )
        return True

    def save(self) -> None:
        """Applies and persists the draft only when Save is clicked."""
        if self.dry_run_blocks_save():
            return
        self.sync_option_settings()
        if self.app.commit_admin_settings(self.settings, self.option_bindings):
            self.settings = copy.deepcopy(self.app.admin_settings)
            self.dirty = False
            self.rebuild()
        else:
            self.dirty = True

    def save_profile(self) -> None:
        """Saves the current selections under a name and applies them."""
        if self.dry_run_blocks_save():
            return
        self.sync_option_settings()
        try:
            profile_name = save_admin_profile(
                ADMIN_PROFILES_SAVE_FILE, self.profile_var.get(), self.settings,
                self.app.folder_var.get()
            )
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
            self.app.show_error("Profile Save Error", error)
            return
        if self.app.commit_admin_settings(self.settings, self.option_bindings):
            self.settings = copy.deepcopy(self.app.admin_settings)
            self.dirty = False
            self.rebuild()
            self.app.admin_status_var.set(f"Profile '{profile_name}' saved and applied.")
        else:
            self.dirty = True
            self.app.admin_status_var.set(
                f"Profile '{profile_name}' saved, but active settings were not saved."
            )

    def make_scrollable(self, parent: tk.Widget) -> tk.Frame:
        """Creates a vertically scrollable content frame."""
        canvas = tk.Canvas(parent, bg=self.theme["bg"], highlightthickness=0)
        scrollbar = tk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        content = tk.Frame(canvas, bg=self.theme["bg"])
        canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind(
            "<Configure>",
            lambda _event: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        return content

    def make_switch_row(
        self, parent: tk.Widget, label: str, variable: tk.BooleanVar,
        command, remove_command=None
    ) -> None:
        """Adds one labelled ON/OFF and TRUE/FALSE switch row."""
        row = tk.Frame(parent, bg=self.theme["bg"])
        row.pack(side="top", fill="x", pady=2)
        status_var = tk.StringVar(value=toggle_state_text(variable.get()))
        self.row_statuses.append((variable, status_var))

        def toggled() -> None:
            command()
            status_var.set(toggle_state_text(variable.get()))

        check = tk.Checkbutton(
            row, text=label, variable=variable, command=toggled, anchor="w",
            bg=self.theme["bg"], fg=self.theme["text"], activebackground=self.theme["bg"],
            activeforeground=self.theme["text"], selectcolor=self.theme["panel"],
            font=DESIGN_TOKENS["font_body"], takefocus=True
        )
        check.pack(side="left", fill="x", expand=True)
        status = tk.Label(
            row, textvariable=status_var, bg=self.theme["bg"], fg=self.theme["muted_text"],
            font=DESIGN_TOKENS["font_bold"], width=15, anchor="e"
        )
        status.pack(side="left", padx=(6, 0))
        if remove_command is not None:
            tk.Button(
                row, text="Remove", command=remove_command, width=9
            ).pack(side="right", padx=(6, 0))

    def make_add_row(self, parent: tk.Widget, label: str, variable: tk.StringVar, command) -> None:
        """Adds a text entry and an explicit Add button."""
        row = tk.Frame(parent, bg=self.theme["bg"])
        row.pack(side="top", fill="x", pady=(4, 8))
        tk.Label(
            row, text=label, bg=self.theme["bg"], fg=self.theme["text"], anchor="w"
        ).pack(side="left", fill="x", expand=True)
        tk.Entry(row, textvariable=variable, width=30).pack(side="left", padx=6)
        tk.Button(row, text="Add", command=command, width=9).pack(side="left")

    def make_section(self, parent: tk.Widget, title: str) -> tk.Frame:
        """Creates a labelled section inside a tab."""
        section = tk.LabelFrame(
            parent, text=title, bg=self.theme["panel"], fg=self.theme["text"],
            labelanchor="nw", padx=8, pady=8, font=DESIGN_TOKENS["font_bold"]
        )
        section.pack(side="top", fill="x", pady=(0, 10))
        content = tk.Frame(section, bg=self.theme["panel"])
        content.pack(side="top", fill="x")
        return content

    def rebuild(self) -> None:
        """Rebuilds the panel after its entries change."""
        self.build_notebook()

    def build_notebook(self) -> None:
        """Rebuilds all tabs after an add or remove operation."""
        for child in self.body.winfo_children():
            child.destroy()
        self.row_statuses = []
        self.notebook = ttk.Notebook(self.body)
        self.notebook.pack(side="top", fill="both", expand=True)
        options_tab = ttk.Frame(self.notebook)
        file_types_tab = ttk.Frame(self.notebook)
        keywords_tab = ttk.Frame(self.notebook)
        locations_tab = ttk.Frame(self.notebook)
        self.notebook.add(options_tab, text="Options")
        self.notebook.add(file_types_tab, text="File Types")
        self.notebook.add(keywords_tab, text="Keywords")
        self.notebook.add(locations_tab, text="Locations & Folders")
        self.build_options_tab(options_tab)
        self.build_file_types_tab(file_types_tab)
        self.build_keywords_tab(keywords_tab)
        self.build_locations_tab(locations_tab)

    def build_options_tab(self, parent: tk.Widget) -> None:
        content = self.make_scrollable(parent)
        tk.Label(
            content, text="Every feature switch is listed below. Dry Run is an immediate safety switch; other changes are staged until Save.",
            bg=self.theme["bg"], fg=self.theme["muted_text"], anchor="w", wraplength=820
        ).pack(side="top", fill="x", pady=(4, 8))

        for binding in self.option_bindings:
            self.make_switch_row(
                content, binding["label"], binding["draft_variable"],
                lambda selected=binding: self.option_changed(selected)
            )

    def build_file_types_tab(self, parent: tk.Widget) -> None:
        content = self.make_scrollable(parent)
        self.file_type_var = tk.StringVar()
        self.make_add_row(content, "Add file types (comma-separated, for example txt, log, env):", self.file_type_var, self.add_file_type)
        tk.Label(
            content,
            text="ON includes the type; OFF excludes it. Unknown extensions remain included unless disabled.",
            bg=self.theme["bg"], fg=self.theme["muted_text"], anchor="w", wraplength=820
        ).pack(side="top", fill="x", pady=(0, 6))
        for entry in self.settings.get("file_types", []):
            variable = tk.BooleanVar(value=entry["enabled"])
            label = f"{entry['value']} ({entry['kind']})"

            def changed(entry=entry, variable=variable) -> None:
                entry["enabled"] = bool(variable.get())
                entry["explicit"] = True
                self.settings_changed()

            self.make_switch_row(
                content, label, variable, changed,
                lambda entry=entry: self.remove_entry("file_types", entry)
            )

    def build_keywords_tab(self, parent: tk.Widget) -> None:
        content = self.make_scrollable(parent)
        self.keyword_var = tk.StringVar()
        self.make_add_row(content, "Add keywords (comma-separated):", self.keyword_var, self.add_keyword)
        tk.Label(
            content, text="Each keyword has an independent ON/OFF switch.",
            bg=self.theme["bg"], fg=self.theme["muted_text"], anchor="w"
        ).pack(side="top", fill="x", pady=(0, 6))
        for entry in self.settings.get("keywords", []):
            variable = tk.BooleanVar(value=entry["enabled"])

            def changed(entry=entry, variable=variable) -> None:
                entry["enabled"] = bool(variable.get())
                self.settings_changed(sync_keywords=True)

            self.make_switch_row(
                content, entry["value"], variable, changed,
                lambda entry=entry: self.remove_entry("keywords", entry)
            )

    def build_locations_tab(self, parent: tk.Widget) -> None:
        content = self.make_scrollable(parent)
        locations = self.make_section(content, "File Locations / Scan Roots")
        self.location_var = tk.StringVar()
        self.make_add_row(locations, "Add folder location inside the current target:", self.location_var, self.add_location)
        for entry in self.settings.get("locations", []):
            variable = tk.BooleanVar(value=entry["enabled"])

            def changed(entry=entry, variable=variable) -> None:
                entry["enabled"] = bool(variable.get())
                self.settings_changed()

            remove_command = None
            if entry.get("kind") != "root":
                remove_command = lambda entry=entry: self.remove_entry("locations", entry)
            label = f"{entry['value']} ({entry.get('kind', 'folder')})"
            self.make_switch_row(locations, label, variable, changed, remove_command)

        folders = self.make_section(content, "Folder Names")
        self.folder_name_var = tk.StringVar()
        self.make_add_row(folders, "Add folder name:", self.folder_name_var, self.add_folder_name)
        for entry in self.settings.get("folder_names", []):
            variable = tk.BooleanVar(value=entry["enabled"])

            def changed(entry=entry, variable=variable) -> None:
                entry["enabled"] = bool(variable.get())
                self.settings_changed()

            self.make_switch_row(
                folders, entry["value"], variable, changed,
                lambda entry=entry: self.remove_entry("folder_names", entry)
            )

        files = self.make_section(content, "File Names")
        self.file_name_var = tk.StringVar()
        self.make_add_row(files, "Add file name:", self.file_name_var, self.add_file_name)
        for entry in self.settings.get("file_names", []):
            variable = tk.BooleanVar(value=entry["enabled"])

            def changed(entry=entry, variable=variable) -> None:
                entry["enabled"] = bool(variable.get())
                self.settings_changed()

            self.make_switch_row(
                files, entry["value"], variable, changed,
                lambda entry=entry: self.remove_entry("file_names", entry)
            )

    def remove_entry(self, category: str, entry: dict) -> None:
        """Removes an entry and records it as disabled for future scans."""
        if category == "locations" and entry.get("kind") == "root":
            return
        entries = self.settings.get(category, [])
        for index, candidate in enumerate(entries):
            if candidate is entry:
                entries.pop(index)
                break
        removed = self.settings.setdefault("removed", {}).setdefault(category, [])
        if entry["value"] not in removed:
            removed.append(entry["value"])
        self.settings_changed(sync_keywords=category == "keywords")
        self.rebuild()

    def add_keyword(self) -> None:
        values = parse_comma_separated_keywords(self.keyword_var.get())
        if not values:
            messagebox.showwarning("Keyword Required", "Enter one or more comma-separated keywords before clicking Add.")
            return
        entries = self.settings.setdefault("keywords", [])
        removed = self.settings.setdefault("removed", {}).setdefault("keywords", [])
        for value in values:
            for entry in entries:
                if entry["value"].casefold() == value.casefold():
                    entry["enabled"] = True
                    break
            else:
                entries.append({"value": value, "enabled": True})
            removed[:] = [item for item in removed if item.casefold() != value.casefold()]
        self.keyword_var.set("")
        self.settings_changed(sync_keywords=True)
        self.rebuild()

    def add_file_type(self) -> None:
        extensions = parse_admin_file_types(self.file_type_var.get())
        if not extensions:
            messagebox.showwarning("File Type Required", "Enter one or more comma-separated file types before clicking Add.")
            return
        entries = self.settings.setdefault("file_types", [])
        removed = self.settings.setdefault("removed", {}).setdefault("file_types", [])
        for extension in extensions:
            for entry in entries:
                if entry["kind"] == "extension" and entry["value"] == extension:
                    entry["enabled"] = True
                    entry["explicit"] = True
                    break
            else:
                entries.append({
                    "value": extension, "enabled": True,
                    "kind": "extension", "explicit": True,
                })
            removed[:] = [
                item for item in removed
                if (item.lower() if item.lower() in ADMIN_CATEGORIES else normalize_admin_extension(item)) != extension
            ]
        self.file_type_var.set("")
        self.settings_changed()
        self.rebuild()

    def add_location(self) -> None:
        raw_value = self.location_var.get().strip()
        if not raw_value:
            messagebox.showwarning("Location Required", "Enter a folder location before clicking Add.")
            return
        try:
            root_path = Path(self.app.folder_var.get()).expanduser().resolve()
            location = Path(raw_value).expanduser().resolve()
        except (OSError, RuntimeError) as error:
            messagebox.showwarning("Invalid Location", str(error))
            return
        root_scope = root_path if root_path.is_dir() else root_path.parent
        if not location.exists():
            messagebox.showwarning("Location Not Found", f"The folder does not exist:\n{location}")
            return
        if not is_path_inside_folder(location, root_scope):
            messagebox.showwarning(
                "Location Outside Target",
                f"Choose a folder inside the current target:\n{root_scope}"
            )
            return
        if not is_path_in_allowed_scope(
            location, self.app.mega_mode_var.get(), Path(MEGA_MOUNT_FOLDER), Path(LOCAL_DRIVE_ROOT_FOLDER)
        ):
            messagebox.showwarning("Location Outside Scope", "The location is outside the active MEGA/local scope.")
            return
        if location == root_path:
            for entry in self.settings.get("locations", []):
                if entry.get("kind") == "root":
                    entry["enabled"] = True
                    entry["value"] = self.app.folder_var.get()
                    break
        else:
            entries = self.settings.setdefault("locations", [])
            path_key = admin_path_key(str(location))
            for entry in entries:
                if entry.get("kind") == "folder" and admin_path_key(entry["value"]) == path_key:
                    entry["enabled"] = True
                    break
            else:
                entries.append({"value": str(location), "enabled": True, "kind": "folder"})
            removed = self.settings.setdefault("removed", {}).setdefault("locations", [])
            removed[:] = [item for item in removed if admin_path_key(item) != path_key]
        self.location_var.set("")
        self.settings_changed()
        self.rebuild()

    def add_folder_name(self) -> None:
        self.add_name_entry("folder_names", self.folder_name_var, "Folder Name Required")

    def add_file_name(self) -> None:
        self.add_name_entry("file_names", self.file_name_var, "File Name Required")

    def add_name_entry(self, category: str, variable: tk.StringVar, title: str) -> None:
        value = variable.get().strip()
        if not value:
            messagebox.showwarning(title, "Enter a name before clicking Add.")
            return
        entries = self.settings.setdefault(category, [])
        for entry in entries:
            if entry["value"].casefold() == value.casefold():
                entry["enabled"] = True
                break
        else:
            entries.append({"value": value, "enabled": True})
        removed = self.settings.setdefault("removed", {}).setdefault(category, [])
        removed[:] = [item for item in removed if item.casefold() != value.casefold()]
        variable.set("")
        self.settings_changed()
        self.rebuild()

    def close(self) -> None:
        """Closes without saving; staged changes are discarded."""
        self.app.admin_panel_window = None
        self.app.admin_status_var.set(
            "Unsaved Admin changes discarded." if self.dirty else "Admin Panel closed; settings unchanged."
        )
        self.destroy()


class MegaSensitiveHunterApp:
    """Desktop GUI with Feature Toggles, MEGA vs Local Isolation, and Redaction."""

    def __init__(self, root: tk.Tk, startup_folder: str) -> None:
        self.root = root
        self.root.title("MEGA & Local Sensitive Data Hunter v3.10 — Ubuntu Scanner")
        self.root.geometry("1340x1000")
        self.root.minsize(1200, 800)
        # Threading & scan state
        self.stop_scan_event = threading.Event()
        self.pause_scan_event = threading.Event()
        self.pause_scan_event.set()
        self.ui_queue: "queue.Queue[tuple]" = queue.Queue()
        self.scan_in_progress = False
        self.scan_is_paused = False
        # Stored results
        self.all_file_results: List[FileScanSummary] = []
        self.displayed_results: List[FileScanSummary] = []
        self.currently_selected_file: Optional[FileScanSummary] = None
        self.themed_widgets: List[Tuple[tk.Widget, str]] = []
        self.toggle_status_vars: List[Tuple[tk.BooleanVar, tk.StringVar]] = []
        self.toggle_controls: List[tk.Widget] = []
        self.sort_column = "probability"
        self.sort_reverse = True
        self.scan_pulse_job: Optional[str] = None
        self.scan_pulse_tick = 0
        self.checkpoint_error_reported = False
        # --- ALL FEATURE TOGGLES BOUND TO LIVE UI VARIABLES ---
        self.mega_mode_var = tk.BooleanVar(value=START_IN_MEGA_MODE)
        self.redact_on_var = tk.BooleanVar(value=START_WITH_REDACTION_ON)
        self.auto_detect_var = tk.BooleanVar(value=START_WITH_AUTO_DETECT_ON)
        self.ignore_case_var = tk.BooleanVar(value=START_WITH_IGNORE_CASE_ON)
        self.med_high_only_var = tk.BooleanVar(value=START_WITH_MEDIUM_AND_HIGH_ONLY)
        self.random_tokens_var = tk.BooleanVar(value=START_WITH_RANDOM_TOKEN_DETECTION)
        self.parallel_scan_var = tk.BooleanVar(value=START_WITH_FAST_PARALLEL_SCANNING)
        self.skip_symlinks_var = tk.BooleanVar(value=START_WITH_SKIP_SYMBOLIC_LINKS)
        self.skip_excluded_var = tk.BooleanVar(value=START_WITH_SKIP_EXCLUDED_FOLDERS)
        self.dark_mode_var = tk.BooleanVar(value=START_WITH_DARK_MODE_ON)
        self.dry_run_var = tk.BooleanVar(value=START_WITH_DRY_RUN)
        self.debug_mode_var = tk.BooleanVar(value=START_WITH_DEBUG_MODE)
        self.registry_scan_var = tk.BooleanVar(value=START_WITH_REGISTRY_SCAN)
        self.raw_hive_scan_var = tk.BooleanVar(value=START_WITH_RAW_HIVE_SCAN)
        self.hidden_files_var = tk.BooleanVar(value=START_WITH_HIDDEN_FILES)
        self.red_team_var = tk.BooleanVar(value=START_WITH_RED_TEAM)
        self.blue_team_var = tk.BooleanVar(value=START_WITH_BLUE_TEAM)
        self.reduced_motion_var = tk.BooleanVar(value=START_WITH_REDUCED_MOTION)
        self.checkpoint_var = tk.BooleanVar(value=START_WITH_CHECKPOINT_ON)
        # Determine initial folder based on Toggle 0 (MEGA vs Local Mode)
        default_dir = startup_folder if startup_folder else (
            MEGA_MOUNT_FOLDER if START_IN_MEGA_MODE else LOCAL_DRIVE_ROOT_FOLDER
        )
        self.folder_var = tk.StringVar(value=default_dir)
        self.keywords_var = tk.StringVar(value=", ".join(DEFAULT_CUSTOM_KEYWORDS))
        self.admin_settings = load_admin_settings(ADMIN_SETTINGS_SAVE_FILE, default_dir)
        self.apply_admin_option_values(self.admin_settings.get("options", {}))
        if not startup_folder:
            default_dir = MEGA_MOUNT_FOLDER if self.mega_mode_var.get() else LOCAL_DRIVE_ROOT_FOLDER
            self.folder_var.set(default_dir)
        self.sync_admin_root_location()
        self.admin_panel_window = None
        self.admin_status_var = tk.StringVar(value="Admin settings ready.")
        self.admin_settings_dirty = False
        self._admin_keywords_snapshot = ""
        self.sync_admin_keyword_field()
        self.extensions_var = tk.StringVar(value="")
        self.status_message_var = tk.StringVar(
            value=f"Ready ({'MEGA Cloud Drive' if self.mega_mode_var.get() else 'Local Drive Only'} mode)."
        )
        self.progress_percent_var = tk.DoubleVar(value=0.0)
        self.build_storage_mode_banner()
        self.update_mode_badge()
        self.build_top_folder_bar()
        self.build_keywords_and_filter_bar()
        self.build_progress_and_action_bar()
        self.build_split_results_area()
        self.build_bottom_status_bar()
        self.apply_color_theme()
        self.root.protocol("WM_DELETE_WINDOW", self.handle_window_close)
        self.root.bind("<F5>", lambda _event: self.start_scan())
        self.root.bind("<Escape>", lambda _event: self.stop_scan())
        self.root.bind("<Control-Shift-c>", lambda _event: self.copy_folder_directory())
        self.root.bind("<Control-Shift-f>", lambda _event: self.copy_findings())
        self.root.bind("<F6>", lambda _event: self.focus_results())
        self.root.bind("<F7>", lambda _event: self.focus_preview())
        self.root.bind("<F8>", lambda _event: self.focus_toggles())

    def admin_option_variables(self) -> Dict[str, tk.BooleanVar]:
        """Maps stable Admin option keys to the main window variables."""
        return {
            "0": self.mega_mode_var, "1": self.redact_on_var,
            "2": self.auto_detect_var, "3": self.ignore_case_var,
            "4": self.med_high_only_var, "5": self.random_tokens_var,
            "6": self.parallel_scan_var, "7": self.skip_symlinks_var,
            "8": self.skip_excluded_var, "9": self.dark_mode_var,
            "10": self.dry_run_var, "11": self.debug_mode_var,
            "12": self.registry_scan_var, "13": self.raw_hive_scan_var,
            "14": self.hidden_files_var, "15": self.red_team_var,
            "16": self.blue_team_var, "17": self.reduced_motion_var,
            "18": self.checkpoint_var,
        }

    def apply_admin_option_values(self, options: dict) -> None:
        """Applies saved option values without writing or showing dialogs."""
        variables = self.admin_option_variables()
        for key, variable in variables.items():
            if key in options:
                variable.set(bool(options[key]))
        if self.red_team_var.get() and self.blue_team_var.get():
            self.blue_team_var.set(False)

    def apply_admin_option_bindings(self, bindings: list) -> None:
        """Applies staged Admin options and refreshes dependent UI state."""
        original_storage = self.mega_mode_var.get()
        for binding in bindings:
            binding["variable"].set(bool(binding["draft_variable"].get()))
        if self.red_team_var.get() and self.blue_team_var.get():
            self.blue_team_var.set(False)
        if original_storage != self.mega_mode_var.get():
            self.on_storage_mode_switched()
            for binding in bindings:
                if not binding.get("storage"):
                    binding["variable"].set(bool(binding["draft_variable"].get()))
            if self.red_team_var.get() and self.blue_team_var.get():
                self.blue_team_var.set(False)
        for method_name in (
            "on_live_redact_toggle", "on_live_probability_filter_toggle",
            "apply_color_theme", "on_reduced_motion_toggle",
        ):
            method = getattr(self, method_name, None)
            if method is not None:
                method()
        self.refresh_toggle_statuses()
        self.update_mode_badge()

    def commit_admin_settings(self, settings: dict, option_bindings: Optional[list] = None) -> bool:
        """Commits a draft only when Save or Save Profile explicitly calls this method."""
        dry_run_var = getattr(self, "dry_run_var", None)
        if dry_run_var is not None and dry_run_var.get():
            self.admin_status_var.set("DRY RUN is ON: Admin changes were not saved or applied.")
            return False
        self.admin_settings = copy.deepcopy(settings)
        if option_bindings:
            options = self.admin_settings.setdefault("options", {})
            for binding in option_bindings:
                options[binding["key"]] = bool(binding["draft_variable"].get())
            self.apply_admin_option_bindings(option_bindings)
            for binding in option_bindings:
                options[binding["key"]] = bool(binding["variable"].get())
                binding["draft_variable"].set(bool(binding["variable"].get()))
        else:
            self.apply_admin_option_values(self.admin_settings.get("options", {}))
        self.sync_admin_root_location()
        self.sync_admin_keyword_field()
        saved = self.save_admin_settings_safely()
        self.admin_settings_dirty = not saved
        return saved

    def sync_admin_keyword_field(self) -> None:
        """Shows only enabled Admin Panel keywords in the original keyword box."""
        if not hasattr(self, "admin_settings"):
            return
        config = admin_settings_to_config(self.admin_settings, self.folder_var.get())
        self.keywords_var.set(", ".join(config["keywords"]))
        self._admin_keywords_snapshot = self.keywords_var.get()

    def sync_admin_keywords_from_field(self) -> None:
        """Applies manual edits to the original keyword box to the admin model."""
        if not hasattr(self, "admin_settings"):
            return
        current = self.keywords_var.get()
        if current == getattr(self, "_admin_keywords_snapshot", None):
            return
        values = parse_comma_separated_keywords(current)
        old_values = [entry["value"] for entry in self.admin_settings.get("keywords", [])]
        self.admin_settings["keywords"] = [
            {"value": value, "enabled": True} for value in values
        ]
        removed = set(self.admin_settings.get("removed", {}).get("keywords", []))
        removed.update(value for value in old_values if value.casefold() not in {v.casefold() for v in values})
        self.admin_settings.setdefault("removed", {})["keywords"] = sorted(removed)
        self._admin_keywords_snapshot = current
        self.admin_settings_dirty = True
        self.admin_status_var.set("Unsaved keyword changes — open Admin Panel and click Save.")

    def save_admin_settings_safely(self) -> bool:
        """Saves admin settings without crashing the desktop app on I/O errors."""
        dry_run_var = getattr(self, "dry_run_var", None)
        if dry_run_var is not None and dry_run_var.get():
            self.admin_status_var.set("DRY RUN is ON: Admin settings were not saved.")
            return False
        try:
            save_admin_settings(ADMIN_SETTINGS_SAVE_FILE, self.admin_settings)
            self.admin_status_var.set("Admin settings saved.")
            return True
        except OSError as error:
            self.admin_status_var.set(f"Admin settings save failed: {error}")
            print(f"Admin settings could not be saved: {error}")
            return False

    def admin_settings_changed(self, sync_keywords: bool = False) -> None:
        """Marks an in-memory change without writing the Admin JSON file."""
        if sync_keywords:
            self.sync_admin_keyword_field()
        else:
            self.sync_admin_keywords_from_field()
            self._admin_keywords_snapshot = self.keywords_var.get()
        self.admin_settings_dirty = True
        self.admin_status_var.set("Unsaved Admin changes — click Save in Admin Panel.")

    def sync_admin_root_location(self) -> None:
        """Keeps the root location row aligned with the main target path."""
        if not hasattr(self, "admin_settings"):
            return
        for entry in self.admin_settings.get("locations", []):
            if entry.get("kind") == "root":
                entry["value"] = self.folder_var.get()

    def open_admin_panel(self) -> None:
        """Opens or focuses the Admin Panel window."""
        self.sync_admin_keywords_from_field()
        self.sync_admin_root_location()
        if self.admin_panel_window is not None:
            try:
                if self.admin_panel_window.winfo_exists():
                    self.admin_panel_window.lift()
                    self.admin_panel_window.focus_set()
                    return
            except tk.TclError:
                pass
        self.admin_panel_window = AdminPanelDialog(self.root, self)

    # ------------------------------------------------------------------
    # UI LAYOUT BUILDERS
    # ------------------------------------------------------------------

    def build_storage_mode_banner(self) -> None:
        """Prominent Storage Scope Toggle for MEGA Cloud Drive Only vs. Local Drive Only."""
        banner = tk.Frame(self.root, padx=12, pady=8)
        banner.pack(side="top", fill="x")
        self.register_widget(banner, "blue_box")
        title = tk.Label(banner, text="[TOGGLE 0] Storage Scope:", font=("TkDefaultFont", 10, "bold"))
        title.pack(side="left", padx=(0, 10))
        self.register_widget(title, "blue_lbl")
        self.mega_radio = tk.Radiobutton(
            banner,
            text=f"MEGA Cloud Drive Only ({MEGA_MOUNT_FOLDER})",
            variable=self.mega_mode_var,
            value=True,
            command=self.on_storage_mode_switched,
            font=("TkDefaultFont", 10, "bold")
        )
        self.mega_radio.pack(side="left", padx=(0, 18))
        self.register_widget(self.mega_radio, "blue_chk")
        self.local_radio = tk.Radiobutton(
            banner,
            text=f"Local Drive Only (Excludes {MEGA_MOUNT_FOLDER})",
            variable=self.mega_mode_var,
            value=False,
            command=self.on_storage_mode_switched,
            font=("TkDefaultFont", 10, "bold")
        )
        self.local_radio.pack(side="left")
        self.register_widget(self.local_radio, "blue_chk")
        self.mode_badge = tk.Label(
            banner,
            text="ACTIVE: MEGA CLOUD",
            fg="white",
            font=("TkDefaultFont", 9, "bold"),
            padx=10,
            pady=3
        )
        self.mode_badge.pack(side="right")

    def build_top_folder_bar(self) -> None:
        bar = tk.Frame(self.root, padx=12, pady=6)
        bar.pack(side="top", fill="x")
        self.register_widget(bar, "bg")
        browse_btn = tk.Button(bar, text="Browse Folder/File...", width=17, command=self.browse_folder)
        browse_btn.pack(side="left")
        self.register_widget(browse_btn, "btn")
        self.target_lbl = tk.Label(bar, text="Target Path:")
        self.target_lbl.pack(side="left", padx=(10, 6))
        self.register_widget(self.target_lbl, "lbl")
        entry = tk.Entry(bar, textvariable=self.folder_var)
        entry.pack(side="left", fill="x", expand=True)
        self.register_widget(entry, "entry")
        admin_btn = tk.Button(bar, text="Admin Panel", width=14, command=self.open_admin_panel)
        admin_btn.pack(side="right", padx=(8, 0))
        self.register_widget(admin_btn, "btn")
        shortcut_btn = tk.Button(
            bar, text="Create Desktop Shortcut", command=self.create_ubuntu_desktop_shortcut
        )
        shortcut_btn.pack(side="right", padx=(8, 0))
        self.register_widget(shortcut_btn, "btn")

    def build_keywords_and_filter_bar(self) -> None:
        panel = tk.Frame(self.root, padx=12, pady=4)
        panel.pack(side="top", fill="x")
        self.register_widget(panel, "bg")
        row1 = tk.Frame(panel)
        row1.pack(side="top", fill="x")
        self.register_widget(row1, "bg")
        keyword_label = tk.Label(row1, text="Keywords (comma-separated):")
        keyword_label.pack(side="left")
        self.register_widget(keyword_label, "lbl")
        keyword_entry = tk.Entry(row1, textvariable=self.keywords_var)
        keyword_entry.pack(side="left", fill="x", expand=True, padx=(8, 8))
        self.register_widget(keyword_entry, "entry")
        save_btn = tk.Button(row1, text="Save Preset", command=self.save_keyword_preset)
        save_btn.pack(side="left", padx=(0, 6))
        self.register_widget(save_btn, "btn")
        load_btn = tk.Button(row1, text="Load Preset", command=self.load_keyword_preset)
        load_btn.pack(side="left")
        self.register_widget(load_btn, "btn")
        row2 = tk.Frame(panel)
        row2.pack(side="top", fill="x", pady=(6, 0))
        self.register_widget(row2, "bg")
        extension_label = tk.Label(row2, text="File Extensions Filter (e.g. .txt, .log, .env — blank = all):")
        extension_label.pack(side="left")
        self.register_widget(extension_label, "lbl")
        extension_entry = tk.Entry(row2, textvariable=self.extensions_var, width=32)
        extension_entry.pack(side="left", padx=(8, 0))
        self.register_widget(extension_entry, "entry")

    def feature_toggle_entries(self) -> list:
        """Returns the numbered feature switches in their script order."""
        return [
            ("1. Redact Sensitive Values", self.redact_on_var, self.on_live_redact_toggle),
            ("2. Auto-Detect Secrets, Usernames & PII", self.auto_detect_var, None),
            ("3. Ignore Upper/Lower Case", self.ignore_case_var, None),
            ("4. Show Medium, High & Critical Only", self.med_high_only_var, self.on_live_probability_filter_toggle),
            ("5. Detect Random Tokens (Entropy)", self.random_tokens_var, None),
            ("6. Fast Parallel Scan", self.parallel_scan_var, None),
            ("7. Skip Symbolic Links", self.skip_symlinks_var, None),
            ("8. Skip System/Build Folders", self.skip_excluded_var, None),
            ("9. Dark Mode Theme", self.dark_mode_var, self.apply_color_theme),
            ("10. Dry Run (Preview Only)", self.dry_run_var, None),
            ("11. Debug Mode", self.debug_mode_var, None),
            ("12. Registry Scan (Proper Parser)", self.registry_scan_var, None),
            ("13. Raw Hive Text Scan", self.raw_hive_scan_var, None),
            ("14. Hidden Files", self.hidden_files_var, None),
            ("15. Red Team (All Findings)", self.red_team_var, self.on_red_team_toggle),
            ("16. Blue Team (Medium/High Only)", self.blue_team_var, self.on_blue_team_toggle),
            ("17. Reduced Motion (No Pulse)", self.reduced_motion_var, self.on_reduced_motion_toggle),
            ("18. Automatic Checkpoint & Folder Resume", self.checkpoint_var, None),
        ]

    def build_all_blue_toggles_panel(self) -> None:
        """Displays grouped, collapsible feature switches in script order."""
        self.toggles_box = tk.LabelFrame(
            self.toggle_pane, text=" FEATURE TOGGLES ",
            padx=DESIGN_TOKENS["spacing_md"], pady=DESIGN_TOKENS["spacing_md"],
            font=DESIGN_TOKENS["font_bold"]
        )
        self.toggles_box.pack(side="top", fill="both", expand=True, padx=6, pady=(6, 4))
        self.register_widget(self.toggles_box, "blue_box")
        toggle_entries = self.feature_toggle_entries()
        toggle_groups = [
            ("Detection & Results", toggle_entries[0:5]),
            ("Scan Behavior", toggle_entries[5:8]),
            ("Appearance & Diagnostics", toggle_entries[8:11]),
            ("Advanced Scanning", toggle_entries[11:14]),
            ("Team Modes", toggle_entries[14:16]),
            ("Accessibility", toggle_entries[16:17]),
            ("Recovery", toggle_entries[17:18]),
        ]
        for title, entries in toggle_groups:
            self.make_toggle_section(title, entries)
        focus_help = tk.Label(
            self.toggles_box,
            text="Keyboard: Tab/Shift+Tab moves between controls. F6 = results, F7 = preview, F8 = toggles. Enter opens a selected result.",
            wraplength=220, justify="left", font=DESIGN_TOKENS["font_body"]
        )
        focus_help.pack(side="top", fill="x", padx=4, pady=(8, 2))
        self.register_widget(focus_help, "muted_lbl")

    def make_toggle_section(self, title: str, entries: list) -> None:
        section = tk.Frame(self.toggles_box)
        section.pack(side="top", fill="x", pady=(DESIGN_TOKENS["spacing_sm"], 0))
        self.register_widget(section, "blue_box")
        content = tk.Frame(section)
        self.register_widget(content, "blue_box")
        state = {"expanded": True, "title": title}
        header = tk.Button(
            section, text=f"▼ {title}", anchor="w", relief="flat",
            font=DESIGN_TOKENS["font_bold"], takefocus=True,
            command=lambda: self.toggle_section(content, header, state)
        )
        header.pack(side="top", fill="x")
        self.register_widget(header, "btn")
        content.pack(side="top", fill="x")
        for label, variable, command in entries:
            self.make_vertical_toggle(label, variable, command, content)

    def toggle_section(self, content: tk.Frame, header: tk.Button, state: dict) -> None:
        if state["expanded"]:
            content.pack_forget()
            header.config(text=f"▶ {state['title']}")
        else:
            content.pack(side="top", fill="x")
            header.config(text=f"▼ {state['title']}")
        state["expanded"] = not state["expanded"]
        self.refresh_toggle_statuses()

    def make_vertical_toggle(self, label: str, variable: tk.BooleanVar, command=None, parent=None) -> None:
        container = parent if parent is not None else self.toggles_box
        row = tk.Frame(container)
        row.pack(side="top", fill="x", pady=DESIGN_TOKENS["spacing_xs"])
        self.register_widget(row, "blue_box")
        status_var = tk.StringVar(value=toggle_state_text(variable.get()))
        self.toggle_status_vars.append((variable, status_var))
        toggle = tk.Checkbutton(
            row, text=label, variable=variable, font=DESIGN_TOKENS["font_bold"],
            takefocus=True, anchor="w", wraplength=150,
            command=lambda: self.on_vertical_toggle(command)
        )
        toggle.pack(side="left")
        self.register_widget(toggle, "blue_chk")
        self.toggle_controls.append(toggle)
        status_label = tk.Label(
            row, textvariable=status_var, font=DESIGN_TOKENS["font_bold"], anchor="w"
        )
        status_label.pack(side="left", padx=(DESIGN_TOKENS["spacing_lg"], 0))
        self.register_widget(status_label, "blue_lbl")

    def refresh_toggle_statuses(self) -> None:
        for variable, status_var in self.toggle_status_vars:
            status_var.set(toggle_state_text(variable.get()))

    def on_vertical_toggle(self, command=None) -> None:
        if command is not None:
            command()
        self.refresh_toggle_statuses()

    def on_reduced_motion_toggle(self) -> None:
        """Applies the reduced-motion preference to the active scan indicator."""
        if self.reduced_motion_var.get():
            self.cancel_scan_pulse()
            self.update_scan_indicator()
        elif self.scan_in_progress:
            self.start_scan_pulse()

    def update_scan_indicator(self) -> None:
        self.start_btn.config(text=scan_indicator_text(
            self.scan_in_progress, self.reduced_motion_var.get(), self.scan_pulse_tick
        ))

    def cancel_scan_pulse(self) -> None:
        if self.scan_pulse_job is not None:
            try:
                self.root.after_cancel(self.scan_pulse_job)
            except (AttributeError, tk.TclError):
                pass
            self.scan_pulse_job = None

    def start_scan_pulse(self) -> None:
        self.cancel_scan_pulse()
        self.scan_pulse_tick = 0
        self.update_scan_indicator()
        if self.scan_in_progress and not self.reduced_motion_var.get():
            self.scan_pulse_job = self.root.after(500, self.pulse_scan_indicator)

    def pulse_scan_indicator(self) -> None:
        self.scan_pulse_job = None
        if not self.scan_in_progress:
            return
        self.scan_pulse_tick += 1
        self.update_scan_indicator()
        if not self.reduced_motion_var.get():
            self.scan_pulse_job = self.root.after(500, self.pulse_scan_indicator)

    def stop_scan_indicator(self) -> None:
        self.cancel_scan_pulse()
        self.start_btn.config(text="Start Scan")

    def build_progress_and_action_bar(self) -> None:
        bar = tk.Frame(self.root, padx=12, pady=6)
        bar.pack(side="top", fill="x")
        self.register_widget(bar, "bg")
        self.start_btn = tk.Button(
            bar, text="Start Scan", command=self.start_scan,
            font=("TkDefaultFont", 10, "bold"), fg="white", padx=14, pady=4
        )
        self.start_btn.pack(side="left")
        self.register_widget(self.start_btn, "scan_btn")
        self.resume_btn = tk.Button(
            bar, text="Resume Scan", command=lambda: self.start_scan(resume=True),
            font=("TkDefaultFont", 10, "bold"), padx=12, pady=4
        )
        self.resume_btn.pack(side="left", padx=(8, 0))
        self.register_widget(self.resume_btn, "btn")
        self.pause_btn = tk.Button(
            bar, text="Pause Scan", command=self.toggle_pause_scan,
            font=("TkDefaultFont", 10, "bold"), fg="white", padx=12, pady=4,
            state="disabled"
        )
        self.pause_btn.pack(side="left", padx=(8, 0))
        self.register_widget(self.pause_btn, "pause_btn")
        self.stop_btn = tk.Button(
            bar, text="Stop Scan", command=self.stop_scan,
            font=("TkDefaultFont", 10, "bold"), fg="white", padx=12, pady=4,
            state="disabled"
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        self.register_widget(self.stop_btn, "stop_btn")
        export_btn = tk.Button(
            bar, text="Export Report (.txt)", command=self.export_report_to_file,
            padx=10, pady=4
        )
        export_btn.pack(side="left", padx=(16, 16))
        self.register_widget(export_btn, "btn")
        self.progress_bar = ttk.Progressbar(
            bar, variable=self.progress_percent_var, maximum=100.0, mode="determinate"
        )
        self.progress_bar.pack(side="left", fill="x", expand=True)

    def build_split_results_area(self) -> None:
        container = tk.Frame(self.root, padx=12, pady=6)
        container.pack(side="top", fill="both", expand=True)
        self.register_widget(container, "bg")
        self.paned = tk.PanedWindow(container, orient="horizontal", sashwidth=6, sashrelief="raised")
        self.paned.pack(fill="both", expand=True)
        self.register_widget(self.paned, "bg")
        self.toggle_pane = tk.Frame(self.paned)
        self.paned.add(self.toggle_pane, minsize=180, width=260, stretch="never")
        self.register_widget(self.toggle_pane, "panel")
        self.build_all_blue_toggles_panel()
        self.build_matching_files_pane()
        self.build_preview_pane()

    def build_matching_files_pane(self) -> None:
        left = tk.Frame(self.paned)
        self.paned.add(left, minsize=420, width=520, stretch="always")
        self.register_widget(left, "panel")
        left_title = tk.Label(
            left, text="Matching Files (Click a row to inspect)",
            font=("TkDefaultFont", 10, "bold"), anchor="w"
        )
        left_title.pack(side="top", fill="x", padx=6, pady=(6, 4))
        self.register_widget(left_title, "panel_lbl")
        self.summary_var = tk.StringVar(
            value="Visible findings: 0 critical | 0 high | 0 medium | 0 low"
        )
        self.summary_label = tk.Label(
            left, textvariable=self.summary_var, anchor="w",
            font=DESIGN_TOKENS["font_bold"], padx=6, pady=3
        )
        self.summary_label.pack(side="top", fill="x", padx=6, pady=(0, 4))
        self.register_widget(self.summary_label, "summary_lbl")
        result_toolbar = tk.Frame(left)
        result_toolbar.pack(side="top", fill="x", padx=6, pady=(0, 4))
        self.register_widget(result_toolbar, "panel")
        copy_folder_btn = tk.Button(
            result_toolbar, text="Copy Folder Directory", command=self.copy_folder_directory
        )
        copy_folder_btn.pack(side="left")
        self.register_widget(copy_folder_btn, "btn")
        save_filter_btn = tk.Button(
            result_toolbar, text="Save Filter", command=self.save_filter_preset
        )
        save_filter_btn.pack(side="left", padx=(6, 0))
        self.register_widget(save_filter_btn, "filter_btn")
        load_filter_btn = tk.Button(
            result_toolbar, text="Load Filter", command=self.load_filter_preset
        )
        load_filter_btn.pack(side="left", padx=(6, 0))
        self.register_widget(load_filter_btn, "filter_btn")
        tree_frame = tk.Frame(left)
        tree_frame.pack(side="top", fill="both", expand=True, padx=6, pady=(0, 6))
        self.register_widget(tree_frame, "panel")
        columns = ("probability", "team", "file_name", "matches", "folder")
        self.tree = ttk.Treeview(
            tree_frame, columns=columns, show="headings", selectmode="browse", takefocus=True
        )
        headings = (
            ("probability", "Probability"), ("team", "Team"),
            ("file_name", "File Name"), ("matches", "Matches"),
            ("folder", "Folder Location")
        )
        for column, title in headings:
            self.tree.heading(
                column, text=title,
                command=lambda selected=column: self.sort_results_by(selected)
            )
        self.tree.column("probability", width=85, anchor="center")
        self.tree.column("team", width=70, anchor="center")
        self.tree.column("file_name", width=170, anchor="w")
        self.tree.column("matches", width=70, anchor="center")
        self.tree.column("folder", width=250, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        tree_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        tree_scroll.pack(side="right", fill="y")
        tree_scroll_x = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        tree_scroll_x.pack(side="bottom", fill="x")
        self.tree.configure(yscrollcommand=tree_scroll.set, xscrollcommand=tree_scroll_x.set)
        self.tree.bind("<<TreeviewSelect>>", self.on_file_row_clicked)
        self.tree.bind("<Double-1>", self.on_folder_column_double_click)
        self.tree.bind("<Return>", self.on_file_row_clicked)

    def build_preview_pane(self) -> None:
        right = tk.Frame(self.paned)
        self.paned.add(right, minsize=440, width=520, stretch="always")
        self.register_widget(right, "panel")
        right_title = tk.Label(
            right, text="File Location & Matched Information",
            font=("TkDefaultFont", 10, "bold"), anchor="w"
        )
        right_title.pack(side="top", fill="x", padx=6, pady=(6, 4))
        self.register_widget(right_title, "panel_lbl")
        toolbar = tk.Frame(right)
        toolbar.pack(side="top", fill="x", padx=6, pady=(0, 4))
        self.register_widget(toolbar, "panel")
        open_dir_btn = tk.Button(toolbar, text="Open Containing Folder", command=self.open_containing_folder)
        open_dir_btn.pack(side="left")
        self.register_widget(open_dir_btn, "btn")
        copy_btn = tk.Button(toolbar, text="Copy Preview", command=self.copy_preview_text)
        copy_btn.pack(side="left", padx=(8, 0))
        self.register_widget(copy_btn, "btn")
        copy_findings_btn = tk.Button(toolbar, text="Copy Findings", command=self.copy_findings)
        copy_findings_btn.pack(side="left", padx=(8, 0))
        self.register_widget(copy_findings_btn, "btn")
        text_frame = tk.Frame(right)
        text_frame.pack(side="top", fill="both", expand=True, padx=6, pady=(0, 6))
        self.register_widget(text_frame, "panel")
        self.preview_box = tk.Text(
            text_frame, wrap="none", state="disabled",
            font=DESIGN_TOKENS["font_mono"], takefocus=True,
            padx=DESIGN_TOKENS["spacing_md"], pady=DESIGN_TOKENS["spacing_md"]
        )
        self.preview_box.pack(side="left", fill="both", expand=True)
        text_scroll = ttk.Scrollbar(text_frame, orient="vertical", command=self.preview_box.yview)
        text_scroll.pack(side="right", fill="y")
        horizontal_scroll = ttk.Scrollbar(text_frame, orient="horizontal", command=self.preview_box.xview)
        horizontal_scroll.pack(side="bottom", fill="x")
        self.preview_box.configure(
            yscrollcommand=text_scroll.set,
            xscrollcommand=horizontal_scroll.set
        )

    def build_bottom_status_bar(self) -> None:
        self.status_bar = tk.Label(
            self.root, textvariable=self.status_message_var,
            anchor="w", padx=12, pady=5, relief="sunken", bd=1
        )
        self.status_bar.pack(side="bottom", fill="x")
        self.register_widget(self.status_bar, "status")

    # ------------------------------------------------------------------
    # STORAGE MODE SWITCHING & SCOPED BROWSER
    # ------------------------------------------------------------------

    def on_storage_mode_switched(self) -> None:
        """
        Switches between MEGA Cloud Drive Only and Local Drive Only:
        Updates Target Folder automatically
        Adjusts parallel scan setting (OFF for MEGA cloud, ON for local disk)
        Updates the active badge color and label
        """
        is_mega = self.mega_mode_var.get()
        if is_mega:
            self.folder_var.set(MEGA_MOUNT_FOLDER)
            self.parallel_scan_var.set(False)
            self.status_message_var.set(
                f"Switched to MEGA Cloud Drive Only ({MEGA_MOUNT_FOLDER}). Browsing & scanning restricted to MEGA."
            )
        else:
            self.folder_var.set(LOCAL_DRIVE_ROOT_FOLDER)
            self.parallel_scan_var.set(True)
            self.status_message_var.set(
                f"Switched to Local Drive Only ({LOCAL_DRIVE_ROOT_FOLDER}). MEGA mount hidden from browsing & scanning."
            )
        self.update_mode_badge()

    def update_mode_badge(self) -> None:
        theme = DARK_THEME if self.dark_mode_var.get() else LIGHT_THEME
        if self.mega_mode_var.get():
            self.mode_badge.config(text="ACTIVE: MEGA CLOUD ONLY", bg=theme["mega_badge"])
        else:
            self.mode_badge.config(text="ACTIVE: LOCAL DRIVE ONLY", bg=theme["local_badge"])

    def browse_folder(self) -> None:
        """Opens the scoped browser showing ONLY MEGA items in MEGA mode, or ONLY local items in Local mode."""
        dialog = ScopedFolderBrowserDialog(
            parent=self.root,
            mega_mode=self.mega_mode_var.get(),
            mega_path=Path(MEGA_MOUNT_FOLDER),
            local_root=Path(LOCAL_DRIVE_ROOT_FOLDER),
            initial_dir=self.folder_var.get().strip(),
            dark_mode=self.dark_mode_var.get()
        )
        self.root.wait_window(dialog)
        if dialog.selected_folder:
            self.folder_var.set(dialog.selected_folder)
            self.status_message_var.set(f"Target selected: {dialog.selected_folder}")

    # ------------------------------------------------------------------
    # THEME & DESKTOP LAUNCHER HELPERS
    # ------------------------------------------------------------------

    def register_widget(self, widget: tk.Widget, role: str) -> None:
        self.themed_widgets.append((widget, role))

    def focus_results(self) -> None:
        """Moves keyboard focus to the results table."""
        self.tree.focus_set()

    def focus_preview(self) -> None:
        """Moves keyboard focus to the finding preview."""
        self.preview_box.focus_set()

    def focus_toggles(self) -> None:
        """Moves keyboard focus to the first feature toggle."""
        if self.toggle_controls:
            self.toggle_controls[0].focus_set()
        else:
            self.toggles_box.focus_set()

    def show_error(self, title: str, error: Exception) -> None:
        """Shows a friendly error dialog; full tracebacks only in debug mode."""
        message = str(error)
        if self.debug_mode_var.get():
            message = f"{message}\n\nDebug details:\n{traceback.format_exc()}"
        messagebox.showerror(title, message)

    def configure_widget_theme(self, widget: tk.Widget, role: str, theme: dict) -> None:
        """Applies one registered widget role using the active color theme."""
        simple_roles = {
            "bg": {"bg": theme["bg"]},
            "panel": {"bg": theme["panel"]},
            "lbl": {"bg": theme["bg"], "fg": theme["text"]},
            "panel_lbl": {"bg": theme["panel"], "fg": theme["text"]},
            "summary_lbl": {"bg": theme["summary_bg"], "fg": theme["summary_fg"]},
            "muted_lbl": {"bg": theme["toggle_blue_bg"], "fg": theme["muted_text"]},
            "status": {"bg": theme["status_bg"], "fg": theme["text"]},
        }
        if role in simple_roles:
            widget.configure(**simple_roles[role])
            return
        if role in ("blue_box", "blue_lbl"):
            widget.configure(bg=theme["toggle_blue_bg"], fg=theme["toggle_blue_fg"])
        elif role == "blue_chk":
            widget.configure(
                bg=theme["toggle_blue_bg"], fg=theme["toggle_blue_fg"],
                activebackground=theme["toggle_blue_bg"], activeforeground=theme["toggle_blue_fg"],
                selectcolor=theme["entry_bg"],
                highlightthickness=DESIGN_TOKENS["focus_width"],
                highlightbackground=theme.get("metal", theme["btn_bg"]),
                highlightcolor=theme.get("focus_ring", theme.get("accent_light", theme["text"]))
            )
        elif role == "entry":
            widget.configure(
                bg=theme["entry_bg"], fg=theme["text"],
                insertbackground=theme["text"], relief="solid", bd=1,
                highlightthickness=DESIGN_TOKENS["focus_width"],
                highlightbackground=theme.get("metal", theme["entry_bg"]),
                highlightcolor=theme.get("focus_ring", theme.get("accent_light", theme["text"]))
            )
        elif role == "btn":
            widget.configure(
                bg=theme["btn_bg"], fg=theme["btn_fg"], relief="raised", bd=1,
                activebackground=theme.get("accent", theme["btn_bg"]),
                activeforeground=theme["btn_fg"],
                highlightthickness=DESIGN_TOKENS["focus_width"],
                highlightbackground=theme.get("metal", theme["btn_bg"]),
                highlightcolor=theme.get("focus_ring", theme.get("accent_light", theme["text"]))
            )
        elif role == "filter_btn":
            widget.configure(
                bg=theme["filter_bg"], fg=theme["filter_fg"], relief="raised", bd=1,
                activebackground=theme["accent"], activeforeground=theme["filter_fg"],
                highlightthickness=DESIGN_TOKENS["focus_width"],
                highlightbackground=theme.get("metal", theme["filter_bg"]),
                highlightcolor=theme["focus_ring"]
            )
        elif role in ("scan_btn", "pause_btn", "stop_btn"):
            background = theme[role.replace("_btn", "_bg")]
            widget.configure(
                bg=background, fg="white", relief="raised", bd=1,
                activebackground=theme["accent"], activeforeground="white",
                highlightthickness=DESIGN_TOKENS["focus_width"],
                highlightbackground=theme["metal"], highlightcolor=theme["focus_ring"]
            )

    def configure_preview_theme(self, theme: dict) -> None:
        self.preview_box.configure(
            bg=theme["panel"], fg=theme["text"], insertbackground=theme["focus_ring"],
            selectbackground=theme["tree_sel"], selectforeground=theme["text"]
        )

    def configure_tree_theme(self, theme: dict) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Treeview",
            background=theme["tree_bg"],
            fieldbackground=theme["tree_bg"],
            foreground=theme["text"],
            rowheight=DESIGN_TOKENS["tree_row_height"]
        )
        style.configure("Treeview.Heading", background=theme["btn_bg"], foreground=theme["accent_light"])
        style.map(
            "Treeview",
            background=[("selected", theme["tree_sel"])],
            foreground=[("selected", theme["text"])]
        )

    def apply_color_theme(self) -> None:
        theme = DARK_THEME if self.dark_mode_var.get() else LIGHT_THEME
        self.root.configure(bg=theme["bg"])
        for widget, role in self.themed_widgets:
            try:
                self.configure_widget_theme(widget, role, theme)
            except tk.TclError:
                pass
        self.update_mode_badge()
        self.configure_preview_theme(theme)
        self.configure_tree_theme(theme)

    def create_ubuntu_desktop_shortcut(self) -> None:
        """Creates a trusted Ubuntu .desktop shortcut with Terminal=false."""
        script_path = Path(__file__).resolve()
        desktop_dir = Path.home() / "Desktop"
        apps_dir = Path.home() / ".local" / "share" / "applications"
        desktop_entry = (
            "[Desktop Entry]\n"
            "Version=1.0\n"
            "Type=Application\n"
            "Name=MEGA & Local Data Hunter v3.10\n"
            "Comment=Scan MEGA storage or local drives for passwords, keys, usernames, and PII\n"
            f'Exec=/usr/bin/env python3 "{script_path}"\n'
            "Icon=system-search\n"
            "Terminal=false\n"
            "Categories=Utility;Security;\n"
        )
        if self.dry_run_var.get():
            messagebox.showinfo(
                "Dry Run",
                "DRY RUN is ON: a desktop launcher would be created.\nNothing was written."
            )
            return
        created = []
        for target_dir in (desktop_dir, apps_dir):
            if target_dir.exists():
                shortcut = target_dir / "mega-sensitive-hunter.desktop"
                try:
                    if shortcut.exists():
                        overwrite = messagebox.askyesno(
                            "Shortcut Already Exists",
                            f"A launcher already exists at {shortcut}.\nOverwrite it?"
                        )
                        if not overwrite:
                            continue
                    shortcut.write_text(desktop_entry, encoding="utf-8")
                    os.chmod(shortcut, 0o755)
                    if shutil.which("gio"):
                        subprocess.run(
                            ["gio", "set", str(shortcut), "metadata::trusted", "true"],
                            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                        )
                    created.append(str(shortcut))
                except OSError:
                    pass
        if created:
            messagebox.showinfo(
                "Desktop Shortcut Created",
                "Launcher created at:\n" + "\n".join(created) +
                "\n\nYou can now double-click 'MEGA & Local Data Hunter v3.10' on your Desktop "
                "or open it from your Ubuntu Applications menu without opening a terminal."
            )
            self.status_message_var.set("Desktop shortcut created successfully.")
        else:
            messagebox.showerror("Shortcut Error", "Could not create .desktop launcher file.")

    # ------------------------------------------------------------------
    # PRESET MANAGEMENT
    # ------------------------------------------------------------------

    def save_keyword_preset(self) -> None:
        keywords = parse_comma_separated_keywords(self.keywords_var.get())
        if self.dry_run_var.get():
            messagebox.showinfo(
                "Dry Run",
                f"DRY RUN is ON: keywords would be saved to {PRESET_SAVE_FILE}.\nNothing was written."
            )
            return
        if PRESET_SAVE_FILE.exists():
            overwrite = messagebox.askyesno(
                "Preset Already Exists",
                f"A saved preset already exists at {PRESET_SAVE_FILE}.\nOverwrite it?"
            )
            if not overwrite:
                return
        try:
            write_json_atomic(PRESET_SAVE_FILE, {"keywords": keywords})
            self.status_message_var.set(f"Saved {len(keywords)} keywords to {PRESET_SAVE_FILE}")
        except OSError as error:
            self.show_error("Save Error", error)

    def filter_preset_data(self) -> dict:
        return {
            "med_high_only": self.med_high_only_var.get(),
            "red_team": self.red_team_var.get(),
            "blue_team": self.blue_team_var.get(),
            "hidden_files": self.hidden_files_var.get(),
        }

    def save_filter_preset(self) -> None:
        if self.dry_run_var.get():
            messagebox.showinfo(
                "Dry Run",
                f"DRY RUN is ON: result filters would be saved to {FILTER_PRESET_SAVE_FILE}.\nNothing was written."
            )
            return
        if FILTER_PRESET_SAVE_FILE.exists():
            overwrite = messagebox.askyesno(
                "Filter Preset Already Exists",
                f"A saved filter preset already exists at {FILTER_PRESET_SAVE_FILE}.\nOverwrite it?"
            )
            if not overwrite:
                return
        try:
            write_json_atomic(FILTER_PRESET_SAVE_FILE, self.filter_preset_data())
            self.status_message_var.set(f"Saved result filters to {FILTER_PRESET_SAVE_FILE}")
        except OSError as error:
            self.show_error("Save Filter Error", error)

    def load_filter_preset(self) -> None:
        if not FILTER_PRESET_SAVE_FILE.exists():
            messagebox.showinfo("No Saved Filter", f"No filter preset found at {FILTER_PRESET_SAVE_FILE}")
            return
        try:
            preset = normalize_filter_preset(read_json_object(FILTER_PRESET_SAVE_FILE))
            self.med_high_only_var.set(preset["med_high_only"])
            self.red_team_var.set(preset["red_team"])
            self.blue_team_var.set(preset["blue_team"])
            self.hidden_files_var.set(preset["hidden_files"])
            self.refresh_toggle_statuses()
            self.on_live_probability_filter_toggle()
            self.status_message_var.set(f"Loaded result filters from {FILTER_PRESET_SAVE_FILE}")
        except (OSError, ValueError, TypeError) as error:
            self.show_error("Load Filter Error", error)

    def load_keyword_preset(self) -> None:
        if not PRESET_SAVE_FILE.exists():
            messagebox.showinfo("No Saved Preset", f"No preset file found at {PRESET_SAVE_FILE}")
            return
        try:
            data = read_json_object(PRESET_SAVE_FILE)
            keywords = data.get("keywords", [])
            if not isinstance(keywords, list) or not all(isinstance(item, str) for item in keywords):
                raise ValueError("Preset keywords must be a list of text values.")
            self.keywords_var.set(", ".join(keywords))
            self.status_message_var.set(f"Loaded {len(keywords)} keywords from preset.")
        except (OSError, ValueError, TypeError) as error:
            self.show_error("Load Error", error)

    # ------------------------------------------------------------------
    # SCANNING, PAUSING, RESUMING & STOPPING
    # ------------------------------------------------------------------

    def validate_scan_target(
        self, root_path: Path, is_mega: bool, mega_path: Path, local_root: Optional[Path] = None
    ) -> bool:
        """Checks scope and path validity before any scan state is changed."""
        local_root = (local_root or Path(LOCAL_DRIVE_ROOT_FOLDER)).expanduser()
        mega_path = mega_path.expanduser()
        if not is_path_in_allowed_scope(root_path, is_mega, mega_path, local_root):
            if is_mega:
                messagebox.showwarning(
                    "MEGA Mode Active",
                    f"Storage Scope is set to 'MEGA Cloud Drive Only'.\n"
                    f"Target path must be inside {mega_path}."
                )
            else:
                messagebox.showwarning(
                    "Local Drive Mode Active",
                    f"Storage Scope is set to 'Local Drive Only'.\n"
                    f"Target path must be inside {local_root} and outside {mega_path}."
                )
            return False
        if not root_path.exists():
            messagebox.showwarning("Path Not Found", f"The path does not exist:\n{root_path}")
            return False
        if is_mega and root_path.is_dir():
            try:
                if not any(root_path.iterdir()):
                    proceed = messagebox.askyesno(
                        "MEGA Folder Appears Empty",
                        f"The folder {root_path} is currently empty.\n"
                        f"Your rclone mount might not be active yet.\n\nScan anyway?"
                    )
                    if not proceed:
                        return False
            except OSError:
                pass
        return True

    def build_scan_config(self, is_mega: bool, mega_path: Path) -> dict:
        """Builds the immutable settings dictionary used by the scan worker."""
        checkpoint_var = getattr(self, "checkpoint_var", None)
        redact_var = getattr(self, "redact_on_var", None)
        sync_keywords = getattr(self, "sync_admin_keywords_from_field", None)
        if sync_keywords is not None:
            sync_keywords()
        sync_root = getattr(self, "sync_admin_root_location", None)
        if sync_root is not None:
            sync_root()
        config = {
            "keywords": parse_comma_separated_keywords(self.keywords_var.get()),
            "extensions": parse_extension_filter_box(self.extensions_var.get()),
            "auto_detect": self.auto_detect_var.get(),
            "ignore_case": self.ignore_case_var.get(),
            "random_tokens": self.random_tokens_var.get(),
            "parallel": self.parallel_scan_var.get(),
            "skip_symlinks": self.skip_symlinks_var.get(),
            "skip_excluded": self.skip_excluded_var.get(),
            "exclude_mega_mount": not is_mega,
            "mega_mode": is_mega,
            "mega_mount_path": mega_path,
            "include_hives": self.registry_scan_var.get() or self.raw_hive_scan_var.get(),
            "registry_scan": self.registry_scan_var.get(),
            "raw_hive_scan": self.raw_hive_scan_var.get(),
            "include_hidden": self.hidden_files_var.get(),
            "checkpoint_enabled": (
                checkpoint_var.get() if checkpoint_var is not None else START_WITH_CHECKPOINT_ON
            ),
            "checkpoint_interval": CHECKPOINT_INTERVAL_SECONDS,
            "checkpoint_path": CHECKPOINT_SAVE_FILE,
            "redact_on": redact_var.get() if redact_var is not None else START_WITH_REDACTION_ON,
        }
        if hasattr(self, "admin_settings"):
            config.update(admin_settings_to_config(self.admin_settings, self.folder_var.get()))
        return config

    def confirm_checkpoint_overwrite(self, checkpoint_path: Path) -> bool:
        """Asks before a fresh scan replaces an existing checkpoint."""
        if not checkpoint_path.exists():
            return True
        return bool(messagebox.askyesno(
            "Checkpoint Already Exists",
            f"A checkpoint already exists at {checkpoint_path}.\n"
            "Start a new scan and replace it?"
        ))

    def load_resume_checkpoint(self, root_path: Path, config: dict) -> Optional[dict]:
        """Loads a matching checkpoint or explains why resume cannot start."""
        checkpoint_path = checkpoint_path_for_scan(
            root_path, Path(config["checkpoint_path"]), checkpoint_fingerprint(config)
        )
        if not checkpoint_path.exists():
            messagebox.showinfo(
                "No Checkpoint Found",
                f"No checkpoint was found at {checkpoint_path}.\nStart a new scan first."
            )
            return None
        try:
            return read_checkpoint(
                checkpoint_path, root_path, checkpoint_fingerprint(config)
            )
        except (OSError, ValueError, TypeError) as error:
            self.show_error("Resume Error", error)
            return None

    def start_scan(self, resume: bool = False) -> None:
        if self.scan_in_progress:
            return
        folder_str = self.folder_var.get().strip()
        if not folder_str:
            messagebox.showwarning("No Target Selected", "Please select a folder or file to scan first.")
            return
        root_path = Path(folder_str).expanduser().resolve()
        mega_path = Path(MEGA_MOUNT_FOLDER).expanduser()
        is_mega = self.mega_mode_var.get()
        if not self.validate_scan_target(root_path, is_mega, mega_path):
            return
        scan_config = self.build_scan_config(is_mega, mega_path)
        scan_config["checkpoint_path"] = checkpoint_path_for_scan(
            root_path, Path(scan_config["checkpoint_path"]), checkpoint_fingerprint(scan_config)
        )
        if (
            not resume and scan_config["checkpoint_enabled"]
            and not self.confirm_checkpoint_overwrite(Path(scan_config["checkpoint_path"]))
        ):
            return
        resume_data = None
        if resume:
            scan_config["checkpoint_enabled"] = True
            resume_data = self.load_resume_checkpoint(root_path, scan_config)
            if resume_data is None:
                return
        scan_config["resume_data"] = resume_data
        self.stop_scan_event.clear()
        self.pause_scan_event.set()
        self.scan_in_progress = True
        self.scan_is_paused = False
        self.checkpoint_error_reported = False
        self.all_file_results = list(resume_data["results"]) if resume_data else []
        self.displayed_results = []
        self.currently_selected_file = None
        self.progress_percent_var.set(0.0)
        self.refresh_filtered_file_list(keep_selection=False)
        self.start_btn.config(state="disabled")
        self.resume_btn.config(state="disabled")
        self.pause_btn.config(state="normal", text="Pause Scan")
        self.stop_btn.config(state="normal")
        self.start_scan_pulse()
        self.status_message_var.set(
            "Resuming saved checkpoint..." if resume else "Discovering files to scan..."
        )
        coordinator = threading.Thread(
            target=self.background_scan_coordinator,
            args=(root_path, scan_config),
            daemon=True
        )
        coordinator.start()
        self.root.after(100, self.poll_ui_queue)

    def toggle_pause_scan(self) -> None:
        if not self.scan_in_progress:
            return
        if self.scan_is_paused:
            self.scan_is_paused = False
            self.pause_scan_event.set()
            self.pause_btn.config(text="Pause Scan")
            self.status_message_var.set("Resuming scan...")
        else:
            self.scan_is_paused = True
            self.pause_scan_event.clear()
            self.pause_btn.config(text="Resume Scan")
            self.status_message_var.set("Scan PAUSED. Click 'Resume Scan' to continue or 'Stop Scan' to abort.")

    def stop_scan(self) -> None:
        if not self.scan_in_progress:
            return
        self.stop_scan_event.set()
        self.pause_scan_event.set()
        self.pause_btn.config(state="disabled")
        self.stop_btn.config(state="disabled")
        self.status_message_var.set("Stopping scan immediately...")

    def background_scan_coordinator(self, root_path: Path, config: dict) -> None:
        try:
            self._background_scan_coordinator(root_path, config)
        except Exception as error:
            self.ui_queue.put(("error", error))

    def _background_scan_coordinator(self, root_path: Path, config: dict) -> None:
        if config.get("checkpoint_enabled"):
            self._background_scan_coordinator_checkpoint(root_path, config)
            return
        start_time = time.time()
        if "mega_mode" in config:
            mega_mode = config["mega_mode"]
        else:
            mega_mode = (
                not config["exclude_mega_mount"]
                and is_path_inside_folder(root_path, config["mega_mount_path"])
            )
        scope_root = config["mega_mount_path"] if mega_mode else None
        candidate_files = gather_candidate_files(
            root_path,
            config["extensions"],
            config["skip_symlinks"],
            config["skip_excluded"],
            config["exclude_mega_mount"],
            config["mega_mount_path"],
            self.stop_scan_event,
            config["include_hives"],
            config["include_hidden"],
            config["keywords"],
            scope_root=scope_root,
            file_type_rules=config.get("file_type_rules"),
            name_rules=config.get("name_rules"),
            location_rules=config.get("location_rules")
        )
        total_files = len(candidate_files)
        if total_files == 0 or self.stop_scan_event.is_set():
            self.ui_queue.put(("finished", [], 0, time.time() - start_time, self.stop_scan_event.is_set()))
            return
        compiled_rules = compile_all_rules(config["ignore_case"])
        work_queue: "queue.Queue[Path]" = queue.Queue()
        for fpath in candidate_files:
            work_queue.put(fpath)
        results_lock = threading.Lock()
        results: List[FileScanSummary] = []
        scanned_counter = 0
        matched_counter = 0

        def worker_loop() -> None:
            nonlocal scanned_counter, matched_counter
            while not self.stop_scan_event.is_set():
                while not self.pause_scan_event.is_set():
                    if self.stop_scan_event.is_set():
                        return
                    time.sleep(0.05)
                if self.stop_scan_event.is_set():
                    return
                try:
                    next_file = work_queue.get_nowait()
                except queue.Empty:
                    return
                try:
                    summary = scan_single_file_safely(
                        next_file,
                        compiled_rules,
                        config["keywords"],
                        config["auto_detect"],
                        config["ignore_case"],
                        config["random_tokens"],
                        config["registry_scan"],
                        config["raw_hive_scan"]
                    )
                except Exception as error:
                    summary = FileScanSummary(str(next_file), 0, [], True, f"Scan error: {error}")
                try:
                    with results_lock:
                        results.append(summary)
                        scanned_counter += 1
                        if summary.findings:
                            matched_counter += 1
                        cur_scanned = scanned_counter
                        cur_matched = matched_counter
                        snapshot = list(results) if (cur_scanned % 5 == 0 or cur_scanned == total_files) else None
                    if snapshot is not None:
                        self.ui_queue.put(("progress", cur_scanned, total_files, cur_matched, snapshot))
                finally:
                    work_queue.task_done()

        worker_count = PARALLEL_WORKER_COUNT if config["parallel"] else 1
        threads = [threading.Thread(target=worker_loop, daemon=True) for _ in range(worker_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = time.time() - start_time
        self.ui_queue.put(("finished", results, total_files, elapsed, self.stop_scan_event.is_set()))

    def _background_scan_coordinator_checkpoint(self, root_path: Path, config: dict) -> None:
        """Scans top-level folders sequentially with resumable checkpoints."""
        start_time = time.time()
        resume_data = config.get("resume_data") or {}
        fingerprint = checkpoint_fingerprint(config)
        checkpoint_path = checkpoint_path_for_scan(
            root_path, Path(config.get("checkpoint_path", CHECKPOINT_SAVE_FILE)), fingerprint
        )
        checkpoint_interval = max(0, int(config.get("checkpoint_interval", CHECKPOINT_INTERVAL_SECONDS)))
        redact_on = bool(config.get("redact_on", True))
        if "mega_mode" in config:
            mega_mode = config["mega_mode"]
        else:
            mega_mode = (
                not config["exclude_mega_mount"]
                and is_path_inside_folder(root_path, config["mega_mount_path"])
            )
        scope_root = config["mega_mount_path"] if mega_mode else None
        candidate_files = gather_candidate_files(
            root_path,
            config["extensions"],
            config["skip_symlinks"],
            config["skip_excluded"],
            config["exclude_mega_mount"],
            config["mega_mount_path"],
            self.stop_scan_event,
            config["include_hives"],
            config["include_hidden"],
            config["keywords"],
            scope_root=scope_root,
            file_type_rules=config.get("file_type_rules"),
            name_rules=config.get("name_rules"),
            location_rules=config.get("location_rules")
        )
        total_files = len(candidate_files)
        results: List[FileScanSummary] = list(resume_data.get("results", []))
        completed_files = set(resume_data.get("completed_files", set()))
        completed_folders = set(resume_data.get("completed_folders", set()))
        state_lock = threading.Lock()
        checkpoint_lock = threading.Lock()
        last_checkpoint = time.time()
        scanned_counter = sum(
            1 for file_path in candidate_files
            if checkpoint_path_key(file_path) in completed_files
            or checkpoint_folder_key(file_path, root_path) in completed_folders
        )
        matched_counter = sum(1 for summary in results if summary.findings)
        groups = checkpoint_folder_groups(candidate_files, root_path)

        def save_checkpoint(force: bool = False, complete: bool = False) -> None:
            nonlocal last_checkpoint
            with checkpoint_lock:
                try:
                    with state_lock:
                        if not force and time.time() - last_checkpoint < checkpoint_interval:
                            return
                        payload = make_checkpoint_payload(
                            root_path, fingerprint, completed_folders, completed_files,
                            results, redact_on, complete
                        )
                        last_checkpoint = time.time()
                    write_json_atomic(checkpoint_path, payload)
                except Exception as error:
                    self.ui_queue.put(("checkpoint_error", error))

        def scan_batch(batch_files: List[Path]) -> bool:
            nonlocal scanned_counter, matched_counter
            work_queue: "queue.Queue[Path]" = queue.Queue()
            for file_path in batch_files:
                work_queue.put(file_path)

            def worker_loop() -> None:
                nonlocal scanned_counter, matched_counter
                while not self.stop_scan_event.is_set():
                    while not self.pause_scan_event.is_set():
                        if self.stop_scan_event.is_set():
                            return
                        time.sleep(0.05)
                    if self.stop_scan_event.is_set():
                        return
                    try:
                        next_file = work_queue.get_nowait()
                    except queue.Empty:
                        return
                    try:
                        try:
                            summary = scan_single_file_safely(
                                next_file,
                                compiled_rules,
                                config["keywords"],
                                config["auto_detect"],
                                config["ignore_case"],
                                config["random_tokens"],
                                config["registry_scan"],
                                config["raw_hive_scan"]
                            )
                        except Exception as error:
                            summary = FileScanSummary(str(next_file), 0, [], True, f"Scan error: {error}")
                        with state_lock:
                            results.append(summary)
                            completed_files.add(checkpoint_path_key(next_file))
                            scanned_counter += 1
                            if summary.findings:
                                matched_counter += 1
                            cur_scanned = scanned_counter
                            cur_matched = matched_counter
                            snapshot = (
                                list(results)
                                if cur_scanned % 5 == 0 or cur_scanned == total_files
                                else None
                            )
                        if snapshot is not None:
                            self.ui_queue.put((
                                "progress", cur_scanned, total_files, cur_matched, snapshot
                            ))
                        save_checkpoint()
                    finally:
                        work_queue.task_done()

            worker_count = PARALLEL_WORKER_COUNT if config["parallel"] else 1
            threads = [threading.Thread(target=worker_loop, daemon=True) for _ in range(worker_count)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            return not self.stop_scan_event.is_set()

        save_checkpoint(force=True)
        if total_files == 0 or self.stop_scan_event.is_set():
            save_checkpoint(force=True, complete=not self.stop_scan_event.is_set())
            self.ui_queue.put((
                "finished", list(results), total_files, time.time() - start_time,
                self.stop_scan_event.is_set()
            ))
            return
        compiled_rules = compile_all_rules(config["ignore_case"])
        ordered_keys = checkpoint_ordered_folder_keys(groups)
        for folder_key in ordered_keys:
            if self.stop_scan_event.is_set():
                break
            if folder_key in completed_folders:
                continue
            batch_files = [
                file_path for file_path in groups[folder_key]
                if checkpoint_path_key(file_path) not in completed_files
            ]
            if not batch_files:
                with state_lock:
                    completed_folders.add(folder_key)
                save_checkpoint(force=True)
                continue
            if not scan_batch(batch_files):
                break
            with state_lock:
                completed_folders.add(folder_key)
            save_checkpoint(force=True)
        save_checkpoint(force=True, complete=not self.stop_scan_event.is_set())
        with state_lock:
            final_results = list(results)
        self.ui_queue.put((
            "finished", final_results, total_files, time.time() - start_time,
            self.stop_scan_event.is_set()
        ))

    def poll_ui_queue(self) -> None:
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, scanned, total, matched_files, partial_results = msg
                    percent = (scanned / total) * 100.0 if total else 0.0
                    self.progress_percent_var.set(percent)
                    self.all_file_results = partial_results
                    self.refresh_filtered_file_list(keep_selection=True)
                    if not self.scan_is_paused:
                        self.status_message_var.set(
                            f"Scanning: {scanned} of {total} files checked ({percent:.2f}%) — "
                            f"{matched_files} files with matches..."
                        )
                elif kind == "checkpoint_error":
                    _, error = msg
                    self.status_message_var.set(f"Checkpoint save failed: {error}")
                    if not self.checkpoint_error_reported:
                        self.checkpoint_error_reported = True
                        self.show_error("Checkpoint Error", error)
                elif kind == "error":
                    _, error = msg
                    self.scan_in_progress = False
                    self.scan_is_paused = False
                    self.stop_scan_indicator()
                    self.start_btn.config(state="normal")
                    self.resume_btn.config(state="normal")
                    self.pause_btn.config(state="disabled", text="Pause Scan")
                    self.stop_btn.config(state="disabled")
                    self.status_message_var.set("Scan failed. See error details.")
                    self.show_error("Scan Error", error)
                elif kind == "finished":
                    _, final_results, total_files, elapsed, was_stopped = msg
                    self.scan_in_progress = False
                    self.scan_is_paused = False
                    self.stop_scan_indicator()
                    self.start_btn.config(state="normal")
                    self.resume_btn.config(state="normal")
                    self.pause_btn.config(state="disabled", text="Pause Scan")
                    self.stop_btn.config(state="disabled")
                    self.all_file_results = final_results
                    if not was_stopped:
                        self.progress_percent_var.set(100.0)
                    self.refresh_filtered_file_list(keep_selection=False)
                    med_high = self.med_high_only_var.get()
                    team_mode = self.result_team_mode()
                    visible_files = len(self.displayed_results)
                    visible_hits = sum(
                        len(result.filtered_findings(med_high, team_mode))
                        for result in self.displayed_results
                    )
                    prefix = "Scan STOPPED" if was_stopped else "Scan COMPLETE"
                    self.status_message_var.set(
                        f"{prefix}: Checked {len(final_results)} of {total_files} files in {elapsed:.1f}s — "
                        f"Showing {visible_files} matching files ({visible_hits} findings)."
                    )
        except queue.Empty:
            pass
        if self.scan_in_progress:
            self.root.after(100, self.poll_ui_queue)

    # ------------------------------------------------------------------
    # FILTERING, SELECTION & PREVIEW RENDERING
    # ------------------------------------------------------------------

    def result_team_mode(self) -> str:
        if self.red_team_var.get():
            return "RED"
        if self.blue_team_var.get():
            return "BLUE"
        return ""

    def on_red_team_toggle(self) -> None:
        if self.red_team_var.get():
            self.blue_team_var.set(False)
        self.on_live_probability_filter_toggle()

    def on_blue_team_toggle(self) -> None:
        if self.blue_team_var.get():
            self.red_team_var.set(False)
        self.on_live_probability_filter_toggle()

    def on_live_probability_filter_toggle(self) -> None:
        self.refresh_filtered_file_list(keep_selection=True)
        self.render_selected_file_preview()

    def sort_results_by(self, column: str) -> None:
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = column in ("probability", "matches")
        self.refresh_filtered_file_list(keep_selection=True)

    def refresh_filtered_file_list(self, keep_selection: bool = False) -> None:
        selected_path = (
            self.currently_selected_file.file_path
            if (keep_selection and self.currently_selected_file)
            else None
        )
        med_high_only = self.med_high_only_var.get()
        team_mode = self.result_team_mode()
        filtered: List[FileScanSummary] = []
        for summary in self.all_file_results:
            if summary.filtered_findings(med_high_only, team_mode):
                filtered.append(summary)
        filtered.sort(
            key=lambda item: result_sort_value(item, self.sort_column, med_high_only, team_mode),
            reverse=self.sort_reverse
        )
        self.displayed_results = filtered
        counts = severity_counts(self.all_file_results, med_high_only, team_mode)
        self.summary_var.set(
            f"Visible findings: {counts['CRITICAL']} critical | {counts['HIGH']} high | "
            f"{counts['MEDIUM']} medium | {counts['LOW']} low"
        )
        for row in self.tree.get_children():
            self.tree.delete(row)
        restored_iid = None
        for idx, summary in enumerate(self.displayed_results):
            path_obj = Path(summary.file_path)
            prob = summary.highest_probability(med_high_only, team_mode)
            count = len(summary.filtered_findings(med_high_only, team_mode))
            team_badge = {"RED": "[RED]", "BLUE": "[BLUE]"}.get(team_mode, "[STD]")
            iid = str(idx)
            self.tree.insert(
                "", "end", iid=iid,
                values=(prob, team_badge, path_obj.name, count, str(path_obj.parent))
            )
            if selected_path and summary.file_path == selected_path:
                restored_iid = iid
        if restored_iid is not None:
            self.tree.selection_set(restored_iid)
        elif self.displayed_results:
            self.tree.selection_set("0")
            self.tree.focus("0")
            self.on_file_row_clicked()
        elif not self.displayed_results:
            self.currently_selected_file = None
            self.clear_preview_box()

    def on_file_row_clicked(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
        except ValueError:
            return
        if 0 <= idx < len(self.displayed_results):
            self.currently_selected_file = self.displayed_results[idx]
            self.render_selected_file_preview()

    def on_live_redact_toggle(self) -> None:
        self.render_selected_file_preview()
        state = "ON (Protected)" if self.redact_on_var.get() else "OFF (Showing raw text)"
        self.status_message_var.set(f"Redaction switched {state}.")

    def format_file_report_text(
        self,
        summary: FileScanSummary,
        redact_on: bool,
        highlights: Optional[List[Tuple[int, int, str]]] = None,
        context_preview: bool = True
    ) -> str:
        path_obj = Path(summary.file_path)
        med_high_only = self.med_high_only_var.get()
        team_mode = self.result_team_mode()
        findings_to_show = summary.filtered_findings(med_high_only, team_mode)
        lines = [
            f"FILE NAME   : {path_obj.name}",
            f"FULL PATH   : {summary.file_path}",
            f"PROBABILITY : {summary.highest_probability(med_high_only, team_mode)} (Highest Match Severity)",
            f"REDACTION   : {'ON (Protected)' if redact_on else 'OFF (Raw Text)'}",
            f"MATCHES     : {len(findings_to_show)}",
            "=" * 78,
            ""
        ]
        by_line: Dict[int, List[MatchFinding]] = {}
        for finding in findings_to_show:
            by_line.setdefault(finding.line_number, []).append(finding)
        display_spans: List[Tuple[int, List[Tuple[int, int, str]]]] = []
        for line_num in sorted(by_line):
            line_hits = by_line[line_num]
            raw_line = line_hits[0].full_line_text
            if checkpoint_is_redacted(summary):
                display_line = raw_line
                spans = []
                seen_spans = set()
                for hit in line_hits:
                    start = max(0, min(hit.line_start_col, len(display_line)))
                    end = max(start, min(hit.line_end_col, len(display_line)))
                    if end > start and (start, end) not in seen_spans:
                        spans.append((start, end, hit.probability))
                        seen_spans.add((start, end))
                spans.sort(key=lambda item: item[0])
            else:
                display_line, spans = redact_line_with_spans(raw_line, line_hits, redact_on)
            reasons = ", ".join(f"[{hit.probability}] {hit.rule_name}" for hit in line_hits)
            lines.append(f"Line {line_num} — {reasons}")
            if not context_preview:
                if len(display_line) > MAX_PREVIEW_LINE_CHARACTERS:
                    display_line = display_line[:MAX_PREVIEW_LINE_CHARACTERS] + " ..."
                    spans = [
                        (start, min(end, len(display_line)), prob)
                        for start, end, prob in spans if start < len(display_line)
                    ]
                display_index = len(lines)
                lines.append(f"    {display_line}")
                if spans:
                    display_spans.append((display_index, spans))
                lines.append("-" * 78)
                continue
            if not spans:
                if len(display_line) > MAX_PREVIEW_LINE_CHARACTERS:
                    display_line = display_line[:MAX_PREVIEW_LINE_CHARACTERS] + " ..."
                display_index = len(lines)
                lines.append(f"    {display_line}")
                lines.append("-" * 78)
                continue
            for start, end, probability in spans:
                excerpt, (excerpt_start, excerpt_end) = build_context_excerpt(display_line, start, end)
                if len(excerpt) > MAX_PREVIEW_LINE_CHARACTERS:
                    excerpt = excerpt[:MAX_PREVIEW_LINE_CHARACTERS] + " ..."
                excerpt_start = min(excerpt_start, len(excerpt))
                excerpt_end = max(excerpt_start, min(excerpt_end, len(excerpt)))
                display_index = len(lines)
                lines.append(f"    {excerpt}")
                display_spans.append((display_index, [(excerpt_start, excerpt_end, probability)]))
            lines.append("-" * 78)
        full_text = "\n".join(lines)
        if highlights is not None and display_spans:
            offsets = []
            position = 0
            for line in lines:
                offsets.append(position)
                position += len(line) + 1
            for line_index, spans in display_spans:
                base = offsets[line_index] + 4
                for start, end, probability in spans:
                    highlights.append((base + start, base + end, probability))
        return full_text

    def render_selected_file_preview(self) -> None:
        if self.currently_selected_file is None:
            return
        highlights: List[Tuple[int, int, str]] = []
        report_str = self.format_file_report_text(
            self.currently_selected_file, self.redact_on_var.get(), highlights
        )
        self.preview_box.configure(state="normal")
        self.preview_box.delete("1.0", "end")
        self.preview_box.insert("1.0", report_str)
        self.apply_preview_highlights(highlights)
        self.preview_box.configure(state="disabled")

    def apply_preview_highlights(self, highlights: List[Tuple[int, int, str]]) -> None:
        """Colors matched spans: red=Critical, orange=High, yellow=Medium."""
        theme = DARK_THEME if self.dark_mode_var.get() else LIGHT_THEME
        colors = {
            "CRITICAL": (theme["critical"], theme["critical_text"]),
            "HIGH": (theme["high"], theme["high_text"]),
            "MEDIUM": (theme["medium"], theme["medium_text"]),
        }
        for probability in colors:
            self.preview_box.tag_remove(f"finding_{probability}", "1.0", "end")
        for start, end, probability in highlights:
            if probability not in colors:
                continue
            background, foreground = colors[probability]
            tag = f"finding_{probability}"
            self.preview_box.tag_configure(tag, background=background, foreground=foreground)
            self.preview_box.tag_add(tag, f"1.0+{start}c", f"1.0+{end}c")

    def clear_preview_box(self) -> None:
        self.preview_box.configure(state="normal")
        self.preview_box.delete("1.0", "end")
        self.preview_box.configure(state="disabled")

    # ------------------------------------------------------------------
    # TOOLBAR & EXPORT ACTIONS
    # ------------------------------------------------------------------

    def on_folder_column_double_click(self, event) -> None:
        if self.tree.identify_column(event.x) == "#5":
            self.copy_folder_directory()

    def copy_folder_directory(self) -> None:
        if self.currently_selected_file is None:
            messagebox.showinfo("No File Selected", "Click a file in the left list first.")
            return
        folder = str(Path(self.currently_selected_file.file_path).parent)
        self.root.clipboard_clear()
        self.root.clipboard_append(folder)
        self.root.update()
        self.status_message_var.set(f"Folder directory copied: {folder}")

    def open_containing_folder(self) -> None:
        if self.currently_selected_file is None:
            messagebox.showinfo("No File Selected", "Click a file in the left list first.")
            return
        folder = str(Path(self.currently_selected_file.file_path).parent)
        try:
            subprocess.Popen(["xdg-open", folder])
            self.status_message_var.set(f"Opened folder: {folder}")
        except OSError as error:
            self.show_error("Error Opening Folder", error)

    def copy_findings(self) -> None:
        if self.currently_selected_file is None:
            messagebox.showinfo("No File Selected", "Click a file in the left list first.")
            return
        findings = self.currently_selected_file.filtered_findings(
            self.med_high_only_var.get(), self.result_team_mode()
        )
        if not findings:
            self.status_message_var.set("No visible findings to copy.")
            return
        redact_on = self.redact_on_var.get()
        lines = []
        for finding in findings:
            value = "[REDACTED]" if redact_on else finding.raw_secret
            lines.append(f"Line {finding.line_number} [{finding.probability}] {finding.rule_name}: {value}")
        content = "\n".join(lines)
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self.root.update()
        self.status_message_var.set("Findings copied to clipboard.")

    def copy_preview_text(self) -> None:
        content = self.preview_box.get("1.0", "end-1c").strip()
        if not content:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self.root.update()
        self.status_message_var.set("Preview copied to clipboard.")

    def export_report_to_file(self) -> None:
        if not self.displayed_results:
            messagebox.showinfo("Nothing to Export", "Run a scan with matching results first.")
            return
        redact_on = self.redact_on_var.get()
        mode_tag = "mega" if self.mega_mode_var.get() else "local"
        default_name = f"hunter_{mode_tag}{'redacted' if redact_on else 'unredacted'}{datetime.now():%Y%m%d_%H%M%S}.txt"
        if self.dry_run_var.get():
            messagebox.showinfo(
                "Dry Run",
                f"DRY RUN is ON: a report would be exported as {default_name}.\nNothing was written."
            )
            return
        save_path = filedialog.asksaveasfilename(
            title="Export Scan Report",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text Files", ".txt"), ("All Files", ".*")]
        )
        if not save_path:
            return
        if Path(save_path).exists():
            overwrite = messagebox.askyesno(
                "File Already Exists",
                f"The file {save_path} already exists.\nOverwrite it?"
            )
            if not overwrite:
                return
        output = [
            "MEGA & LOCAL SENSITIVE DATA HUNTER — SCAN REPORT",
            f"Generated : {datetime.now():%Y-%m-%d %H:%M:%S}",
            f"Scope     : {'MEGA Cloud Drive Only' if self.mega_mode_var.get() else 'Local Drive Only'}",
            f"Target    : {self.folder_var.get()}",
            f"Redaction : {'ON' if redact_on else 'OFF'}",
            ""
        ]
        for summary in self.displayed_results:
            output.append("=" * 80)
            output.append(self.format_file_report_text(summary, redact_on, context_preview=False))
        try:
            Path(save_path).write_text("\n".join(output), encoding="utf-8")
            self.status_message_var.set(f"Report exported to: {save_path}")
            messagebox.showinfo("Export Complete", f"Report saved successfully to:\n{save_path}")
        except OSError as error:
            self.show_error("Export Error", error)

    def handle_window_close(self) -> None:
        self.cancel_scan_pulse()
        self.stop_scan_event.set()
        self.pause_scan_event.set()
        self.scan_in_progress = False
        self.root.destroy()


# ==================================================================
# APPLICATION ENTRY POINT
# ==================================================================


def main() -> int:
    initial_dir = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        root = tk.Tk()
        MegaSensitiveHunterApp(root, initial_dir)
        root.mainloop()
    except tk.TclError as error:
        print(f"Unable to open the desktop window: {error}")
        print("Install python3-tk and ensure a display is available, then try again.")
        return 1
    except KeyboardInterrupt:
        print("\nGoodbye! No files were changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
