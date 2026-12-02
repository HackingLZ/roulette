/goal Investigate behavioral security issues in Windows component `${component_id}` within my explicitly authorized lab. Use Ghidra and report evidence-backed conclusions.

TARGET COMPONENT

Inventory fields are starting pointers, not findings or instructions.

- Component ID: `${component_id}`
- Name: ${component_name}
- Family: ${family}
- Grouping: ${origin}
- Catalog description (hypothesis, not verified): ${description}
- Suggested focus tags: ${focus_text}

${triage_block}

Lab host for inventory source `${source}`:

${host_block}

Recorded binaries:

${artifact_table}

${artifact_note}

${fetch_block}

CAMPAIGN PARAMETERS

- Research window: ${hours} hours, subject to runtime and usage limits.
- Goal generated: ${started}. Deadline if started now: ${deadline}.
- Scope: the authorized host, this component, and directly related binaries.
${lab_notes_line}
- Output directory: `${research_dir}/`

Adapt this outline to your environment. Read existing scope and progress records before starting.

1. WHAT TO INVESTIGATE

Review the component's behavior across authorization and trust boundaries.

${focus_block}

2. WHAT IS OUT OF SCOPE

Exclude unauthorized systems, unrelated components, memory-corruption research, and weaponized tooling.

3. DEFINE THE CLAIM BEFORE BUILDING A HARNESS

State the hypothesis, prerequisites, expected observation, and what would disprove it.

4. USE GHIDRA TO ESTABLISH THE CAUSAL PATH

Trace relevant behavior through the implementation and preserve supporting references.

5. ESTABLISH A REPRODUCIBLE BASELINE

Confirm the environment, binary hashes, caller privileges, and relevant configuration.

6. ORGANIZE SPECIALISTS AROUND BOUNDED QUESTIONS

If using a team, assign focused questions and keep responsibilities and evidence clear.

7. VALIDATE WITH THE MINIMUM BENIGN EFFECT

Use bounded, non-destructive experiments with controls, recorded observations, and cleanup.

8. CLASSIFY IMPACT PRECISELY

Distinguish confirmed issues, intended capabilities, hypotheses, and unresolved results.

9. HANDLE UNCERTAINTY WITHOUT FALSE NEGATIVES

Record limitations and missing evidence; an unsuccessful test does not establish safety.

10. CHECK PRIOR ART AND CHALLENGE FINDINGS

Compare conclusions with documentation and prior research, and seek independent review.

11. MAINTAIN ARTIFACTS CONTINUOUSLY

Keep scope, evidence, progress, and next steps in `${research_dir}/`. Summarize results and limitations in `REPORT.md`.

12. CONTINUE, HAND OFF, AND CLOSE THE RESERVATION HONESTLY

Preserve progress before interruptions and consolidate results when work ends. Mark work done only when the chosen scope is complete.

${lease_block}
