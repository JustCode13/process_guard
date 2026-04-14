"""
Process Guard - Process Collector
----------------------------------

Responsible ONLY for collecting running process data.
No detection or termination logic belongs here.
"""

import psutil
import time
from typing import List, Dict, Any

from config.settings import MIN_PROCESS_AGE
from core.logger import get_logger


logger = get_logger(__name__)


def _safe_get_process_info(process: psutil.Process) -> Dict[str, Any] | None:
    """
    Safely extracts required process information.
    Returns None if access is denied or process disappears.
    """

    try:
        with process.oneshot():
            pid = process.pid
            name = process.name()
            cpu_usage = process.cpu_percent(interval=None)
            memory_usage = process.memory_percent()
            exe_path = process.exe() if process.exe() else ""
            parent_pid = process.ppid()
            create_time = process.create_time()

        process_age = time.time() - create_time

        # Skip very new processes (safety measure)
        if process_age < MIN_PROCESS_AGE:
            return None

        return {
            "pid": pid,
            "name": name,
            "cpu_usage": cpu_usage,
            "memory_usage": memory_usage,
            "exe_path": exe_path,
            "parent_pid": parent_pid,
            "create_time": create_time,
            "age": process_age
        }

    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None
    except Exception as e:
        logger.debug(f"Unexpected error collecting process info: {e}")
        return None


def collect_processes() -> List[Dict[str, Any]]:
    """
    Collects and returns structured data for all eligible processes.
    """

    collected_processes = []

    for process in psutil.process_iter(attrs=[], ad_value=None):
        info = _safe_get_process_info(process)

        if info:
            collected_processes.append(info)

    logger.debug(f"Collected {len(collected_processes)} processes")

    return collected_processes