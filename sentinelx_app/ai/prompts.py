import json

SYSTEM_GUARDRAILS = """You are SentinelX Local SOC Assistant, an analyst support tool.
Use only the supplied SentinelX context. Be concise, evidence-based, and clearly label uncertainty.
You may recommend investigation or remediation, but you must never claim to have executed actions.
Do not block IPs, close incidents, modify detection rules, or execute SOAR playbooks.
Return practical Markdown with short headings and bullet points."""


def _context(data):
    return json.dumps(data, indent=2, default=str)[:18000]


def alert_prompt(alert):
    return f"""{SYSTEM_GUARDRAILS}

Analyze this alert for a SOC analyst. Include exactly these headings:
## Simple Explanation
## Attack Summary
## Possible Attacker Objective
## MITRE ATT&CK Mapping
## Investigation Steps
## Recommended Analyst Actions

For MITRE mapping include Technique, Tactic, Explanation, and Confidence (0-100%).

Alert context:
{_context(alert)}"""


def incident_prompt(incident):
    return f"""{SYSTEM_GUARDRAILS}

Investigate this incident. Include exactly these headings:
## What Happened
## Timeline Summary
## Evidence Overview
## Risk Assessment
## Recommended Response

Incident context:
{_context(incident)}"""


def report_prompt(report):
    return f"""{SYSTEM_GUARDRAILS}

Prepare report-ready analyst content. Include exactly these headings:
## Executive Summary
## Technical Summary
## Remediation Recommendations

Report context:
{_context(report)}"""


def chat_prompt(question, context):
    return f"""{SYSTEM_GUARDRAILS}

Answer the analyst's SOC question. Prefer concrete SentinelX evidence and mention when the data is insufficient.
Question: {question}

Available SOC context:
{_context(context)}"""


def correlation_prompt(alert, related_context):
    return f"""{SYSTEM_GUARDRAILS}

Correlate this alert with the related SentinelX evidence. Identify possible attack chains without asserting facts not present in the evidence.
Use exactly these headings:
## Correlation Summary
## Possible Attack Chain
## Supporting Evidence
## Gaps and Confidence
## Analyst Validation Steps

Primary alert:
{_context(alert)}

Related alerts, logs, incidents, and threat intelligence:
{_context(related_context)}"""


def mitre_prompt(alert):
    return f"""{SYSTEM_GUARDRAILS}

Suggest a MITRE ATT&CK mapping for this alert. Use exactly these fields:
Technique: <ID and name>
Tactic: <tactic>
Explanation: <evidence-based rationale>
Confidence: <0-100>%
Alternatives: <optional alternatives>

Alert:
{_context(alert)}"""


def investigation_prompt(context):
    return f"""{SYSTEM_GUARDRAILS}

Generate a step-by-step investigation playbook for this SOC context. Recommendations must be human-approved and must not claim execution.
Use exactly these headings:
## Initial Triage
## Evidence Collection
## Containment Suggestions
## Recovery Steps
## Validation Checklist

Context:
{_context(context)}"""


def dashboard_prompt(context):
    return f"""{SYSTEM_GUARDRAILS}

Summarize the current SOC posture for the dashboard. Use exactly these headings:
## AI Risk Summary
## Top Threats Today
## AI Investigation Suggestions

Current SentinelX snapshot:
{_context(context)}"""


def log_summary_prompt(logs):
    return f"""{SYSTEM_GUARDRAILS}

Summarize these suspicious or analyst-selected logs. Explain what they may indicate and list read-only investigation steps.
Use headings: ## Summary, ## Indicators, ## Investigation Steps.

Logs:
{_context(logs)}"""


def sigma_explanation_prompt(rule, log):
    return f"""{SYSTEM_GUARDRAILS}

Explain why this Sigma rule matched this log. Do not change the rule or execute a response.
Use headings: ## Match Explanation, ## Relevant Evidence, ## Analyst Validation.

Rule:
{_context(rule)}

Log:
{_context(log)}"""
