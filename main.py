"""
Process Guard - Entry Point
----------------------------

Start the monitoring system from here.
Run: python main.py
"""

import sys

from core.logger import get_logger
from core.monitor import ProcessMonitor


logger = get_logger(__name__)


def print_banner():
    print("\n" + "=" * 60)
    print("        PROCESS GUARD - Intelligent Monitor")
    print("=" * 60)
    print("Monitoring system processes...")
    print("Press Ctrl + C to stop.\n")


def main():
    """
    Application entry point.
    """

    print_banner()

    monitor = ProcessMonitor()

    try:
        monitor.start()
    except KeyboardInterrupt:
        logger.info("Application interrupted by user.")
    except Exception as e:
        logger.error(f"Fatal application error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()