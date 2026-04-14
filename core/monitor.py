"""
Process Guard - Monitoring Orchestrator
----------------------------------------

Main system engine that connects:
- Process Collector
- Detector
- Terminator
"""

import time
import traceback

from config.settings import SCAN_INTERVAL
from core.logger import get_logger
from core.process_collector import collect_processes
from core.detector import analyze_process
from core.terminator import terminate_process


logger = get_logger(__name__)


class ProcessMonitor:
    """
    Main monitoring controller class.
    """

    def __init__(self):
        self.running = False

    def start(self):
        """
        Start continuous monitoring loop.
        """
        self.running = True
        logger.info("Process Guard monitoring started.")

        while self.running:
            try:
                self._monitor_cycle()
                time.sleep(SCAN_INTERVAL)

            except KeyboardInterrupt:
                logger.info("Monitoring stopped by user.")
                self.stop()

            except Exception as e:
                logger.error(f"Critical monitoring error: {e}")
                logger.debug(traceback.format_exc())
                time.sleep(2)

    def stop(self):
        """
        Stop monitoring loop.
        """
        self.running = False
        logger.info("Process Guard monitoring stopped.")

    def _monitor_cycle(self):
        """
        Execute one monitoring cycle.
        """

        processes = collect_processes()

        for process in processes:
            result = analyze_process(process)

            if result["is_suspicious"]:
                logger.warning(
                    f"Suspicious process identified | "
                    f"PID: {process['pid']} | "
                    f"Name: {process['name']} | "
                    f"Risk Score: {result['risk_score']} | "
                    f"Reasons: {result['reasons']}"
                )

                terminate_process(process)