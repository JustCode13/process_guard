"""
Process Guard - Configuration Settings
---------------------------------------

This file contains all configurable parameters
for the Process Guard monitoring system.

Modify values here to change behavior.
Do NOT modify other files.
"""

import os
from pathlib import Path


# ==========================================================
# PROJECT ROOT PATH
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "process_guard.log"


# ==========================================================
# MONITORING SETTINGS
# ==========================================================

# Time (in seconds) between each monitoring scan
SCAN_INTERVAL = 5


# ==========================================================
# RESOURCE THRESHOLDS
# ==========================================================

# CPU usage percentage above which a process is suspicious
CPU_USAGE_THRESHOLD = 70.0

# Memory usage percentage above which a process is suspicious
MEMORY_USAGE_THRESHOLD = 60.0


# ==========================================================
# BLACKLISTED PROCESS NAMES
# ==========================================================

# These process names will immediately increase risk score
# Example: suspicious scripts, known test malware names
BLACKLISTED_PROCESS_NAMES = {
    "malware.exe",
    "badprocess.exe",
    "crypto_miner.exe",
    "unknown_script.py"
}


# ==========================================================
# WHITELISTED CRITICAL SYSTEM PROCESSES
# ==========================================================

# These processes will NEVER be terminated
# Add system-critical processes here

WHITELISTED_PROCESS_NAMES = {
    "System Idle Process",
    "System",
    "Registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe"
}


# ==========================================================
# SUSPICIOUS PATH RULES
# ==========================================================

# Paths considered suspicious if executable runs from here
SUSPICIOUS_PATH_KEYWORDS = [
    "temp",
    "appdata",
    "roaming",
    "downloads"
]


# ==========================================================
# RISK SCORING SYSTEM
# ==========================================================

# Each condition adds risk points
RISK_WEIGHTS = {
    "high_cpu": 30,
    "high_memory": 25,
    "blacklisted_name": 80,
    "suspicious_path": 20,
    "no_executable_path": 40
}

# If total risk score exceeds this value, process is suspicious
RISK_SCORE_THRESHOLD = 60


# ==========================================================
# TERMINATION SETTINGS
# ==========================================================

# If True → suspicious processes will be terminated
# If False → only log suspicious processes
AUTO_KILL_ENABLED = False

# Timeout before force kill (seconds)
TERMINATE_TIMEOUT = 3


# ==========================================================
# LOGGING SETTINGS
# ==========================================================

LOG_LEVEL = "INFO"  # Options: DEBUG, INFO, WARNING, ERROR, CRITICAL


# ==========================================================
# SAFETY SETTINGS
# ==========================================================

# Minimum process age (seconds) before it can be evaluated
# Prevents killing newly launched legitimate processes
MIN_PROCESS_AGE = 10


# ==========================================================
# ENSURE LOG DIRECTORY EXISTS
# ==========================================================

if not LOG_DIR.exists():
    LOG_DIR.mkdir(parents=True, exist_ok=True)