# Kairos Triage Lab: deferred development plan

Status: proposed backlog only. This is a documentation handoff, not an instruction to start implementation or a claim of availability. Begin only when a maintainer selects this work. Existing repository instructions and accepted work take precedence.

## Objective
Develop static, offline evidence-triage lessons for authorized defensive training.

## Suggested sequence
1. Review current parser, case-export and safety boundaries before starting.
2. Provide benign synthetic artifacts and precomputed expected findings; teach hashing, evidence provenance, uncertainty and manual verification without executing files.
3. Add instructor notes, report completeness grading and a deterministic fallback that works without a local model.

## Acceptance and boundaries
Confirm no sample execution, no network access, no unsafe model tools, bounded parsing and repeatable outputs. No claims of comprehensive malware detection.

## Contributor handoff
- Re-read the current README, agent instructions, roadmap and open pull requests. Check scope and permissions before reusing any material.
- Propose a small, reviewable implementation with explicit acceptance criteria; record source, tests, limitations and remaining tasks.
- Use synthetic or separately authorized data only. No new external integration, deployment, release, or product claim without separate maintainer review.
