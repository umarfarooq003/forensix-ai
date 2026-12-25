"""AI investigation agents."""
from app.ai.agents import (  # noqa: F401
    correlation_agent, evidence_agent, ioc_agent, log_analysis_agent, mitre_agent,
    reporting_agent, threat_hunting_agent,
)

AGENT_MODULES = {
    "evidence_agent": evidence_agent,
    "log_analysis_agent": log_analysis_agent,
    "ioc_agent": ioc_agent,
    "threat_hunting_agent": threat_hunting_agent,
    "mitre_agent": mitre_agent,
    "correlation_agent": correlation_agent,
    "reporting_agent": reporting_agent,
}

__all__ = ["AGENT_MODULES"]
