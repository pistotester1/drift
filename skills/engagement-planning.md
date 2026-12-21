# Engagement Planning & Exploration Graph Playbook

## Purpose
Turn a scoped engagement into a prioritized, evidence-driven investigation graph so agents spend tokens on the highest-value hypotheses and replan as facts change.
## When to use
At assessment start, after recon, after every specialist/test wave, and whenever new evidence invalidates a hypothesis.
## Required knowledge
Scope/policy boundaries, target architecture, vulnerability class prerequisites, coverage concepts, evidence standards.
## Reconnaissance requirements
Scope resolved; assets/technologies/parameters/auth surface ingested; existing findings/knowledge reviewed.
## Preconditions
Authorized task with scope; planner/lead role; no active stop/cancel.
## Testing methodology
1. Seed nodes from uncovered high-value assets/endpoints, auth/tenant indicators, state-changing flows and JS/API surface.
2. Score by expected security impact, uncertainty, prerequisite readiness, novelty and cost; cap low-value breadth.
3. Express each node as a testable hypothesis with target, class, specialist, expected evidence and dependencies.
4. Convert worker reports/counterevidence into graph updates; close dead ends; split vague goals.
5. Re-evaluate frontier after verification/chain/impact results; prefer depth on high-risk surfaces.
## Test cases
- Workflow with checkout/roles -> business logic + authz nodes with prerequisites.
- JS bundle with API routes -> API inventory node before targeted authz/injection nodes.
- Unverified reflection -> XSS node requiring execution-context evidence, not raw string only.
## Positive controls
Node references concrete observed asset/endpoint and describes falsifiable expected evidence.
## Negative controls
Reject nodes that repeat completed negative tests without new angle; reject inventory-only work; reject out-of-scope/policy-excluded classes.
## Evidence requirements
Node IDs, target asset/endpoint IDs, prior evidence/traffic IDs, coverage cell IDs, rationale.
## Common false positives
Checklist coverage without hypotheses; busywork breadth over high-impact depth; duplicating specialist assignments.
## Impact assessment
Prioritize chains of prerequisite -> boundary crossing -> sensitive consequence; deprioritize hygiene.
## Validation requirements
Planner recommendations are planning artifacts, not findings; findings require independent verification.
## Retesting methodology
Re-open a node when new findings/technology/knowledge change prerequisites or a prior blocker is removed.
## Relevant tools
drift_planner, drift_collab, drift_coverage, drift_assets, drift_memory, drift_plan, drift_get_finding, drift_skill.
## Related playbooks
recon-playbook, verification, chain-analysis, impact-escalation.
## Completion criteria
Frontier contains only genuinely actionable in-scope work or explicit blockers; open findings have next steps; no duplicated completed work.
