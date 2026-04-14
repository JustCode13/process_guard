"""
Process Guard - Suspicious Process Detector
--------------------------------------------

Analyzes collected process data and calculates
risk score based on configured rules.
"""

from typing import Dict, Any

from config.settings import (
    CPU_USAGE_THRESHOLD,
    MEMORY_USAGE_THRESHOLD,
    BLACKLISTED_PROCESS_NAMES,
    WHITELISTED_PROCESS_NAMES,
    SUSPICIOUS_PATH_KEYWORDS,
    RISK_WEIGHTS,
    RISK_SCORE_THRESHOLD
)

from core.logger import get_logger


logger = get_logger(__name__)


def _check_high_cpu(process: Dict[str, Any]) -> int:
    if process["cpu_usage"] > CPU_USAGE_THRESHOLD:
        return RISK_WEIGHTS["high_cpu"]
    return 0


def _check_high_memory(process: Dict[str, Any]) -> int:
    if process["memory_usage"] > MEMORY_USAGE_THRESHOLD:
        return RISK_WEIGHTS["high_memory"]
    return 0


def _check_blacklisted_name(process: Dict[str, Any]) -> int:
    name = process["name"].lower()
    if name in {n.lower() for n in BLACKLISTED_PROCESS_NAMES}:
        return RISK_WEIGHTS["blacklisted_name"]
    return 0


def _check_suspicious_path(process: Dict[str, Any]) -> int:
    exe_path = process["exe_path"].lower()

    if not exe_path:
        return RISK_WEIGHTS["no_executable_path"]

    for keyword in SUSPICIOUS_PATH_KEYWORDS:
        if keyword.lower() in exe_path:
            return RISK_WEIGHTS["suspicious_path"]

    return 0


def analyze_process(process: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyze a single process and return suspicion result.
    """

    # Whitelisted processes are automatically safe
    if process["name"] in WHITELISTED_PROCESS_NAMES:
        return {
            "is_suspicious": False,
            "risk_score": 0,
            "reasons": ["whitelisted_process"]
        }

    risk_score = 0
    reasons = []

    cpu_risk = _check_high_cpu(process)
    if cpu_risk:
        risk_score += cpu_risk
        reasons.append("high_cpu_usage")

    memory_risk = _check_high_memory(process)
    if memory_risk:
        risk_score += memory_risk
        reasons.append("high_memory_usage")

    name_risk = _check_blacklisted_name(process)
    if name_risk:
        risk_score += name_risk
        reasons.append("blacklisted_process_name")

    path_risk = _check_suspicious_path(process)
    if path_risk:
        risk_score += path_risk
        if process["exe_path"]:
            reasons.append("suspicious_executable_path")
        else:
            reasons.append("no_executable_path")

    is_suspicious = risk_score >= RISK_SCORE_THRESHOLD

    if is_suspicious:
        logger.warning(
            f"Suspicious process detected | PID: {process['pid']} | "
            f"Name: {process['name']} | Risk: {risk_score} | Reasons: {reasons}"
        )

    return {
        "is_suspicious": is_suspicious,
        "risk_score": risk_score,
        "reasons": reasons
    }