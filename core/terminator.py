"""
Process Guard - Process Terminator
-----------------------------------

Responsible for safely terminating suspicious processes.
"""

import psutil

from config.settings import (
    AUTO_KILL_ENABLED,
    TERMINATE_TIMEOUT,
    WHITELISTED_PROCESS_NAMES
)

from core.logger import get_logger


logger = get_logger(__name__)


def terminate_process(process_data: dict) -> None:
    """
    Safely terminate a suspicious process based on configuration.
    """

    pid = process_data["pid"]
    name = process_data["name"]

    # Double safety check: never terminate whitelisted processes
    if name in WHITELISTED_PROCESS_NAMES:
        logger.info(
            f"Termination skipped (whitelisted) | PID: {pid} | Name: {name}"
        )
        return

    # Respect AUTO_KILL setting
    if not AUTO_KILL_ENABLED:
        logger.info(
            f"Auto-kill disabled. Suspicious process logged only | "
            f"PID: {pid} | Name: {name}"
        )
        return

    try:
        process = psutil.Process(pid)

        logger.warning(
            f"Attempting to terminate process | PID: {pid} | Name: {name}"
        )

        # Try graceful termination
        process.terminate()

        try:
            process.wait(timeout=TERMINATE_TIMEOUT)
            logger.warning(
                f"Process terminated successfully | PID: {pid} | Name: {name}"
            )
        except psutil.TimeoutExpired:
            logger.warning(
                f"Graceful termination failed. Forcing kill | PID: {pid} | Name: {name}"
            )
            process.kill()
            logger.warning(
                f"Process force killed | PID: {pid} | Name: {name}"
            )

    except psutil.NoSuchProcess:
        logger.info(
            f"Process already exited | PID: {pid} | Name: {name}"
        )

    except psutil.AccessDenied:
        logger.error(
            f"Access denied while terminating | PID: {pid} | Name: {name}"
        )

    except Exception as e:
        logger.error(
            f"Unexpected error during termination | PID: {pid} | "
            f"Name: {name} | Error: {e}"
        )