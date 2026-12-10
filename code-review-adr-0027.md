# Docs review: `docs/adr-0027-layered-defenses`

Scope: ADR 0027, the `add-defense` skill (`SKILL.md`, `templates.md`), the decisions README and `mkdocs.yml`.

The approach is sound. The table below lists contradictions to fix before the ADR is accepted.

## Must fix

1. **Held-out findings: the ADR and the skill disagree.**
   - The ADR (decision 4) says the held-out half is "never tuned on".
   - The skill (step 6) says a held-out finding means "a stated reason, **or the rule changes**". That is tuning on the held-out half.
   - Fix: write one rule and use it in both documents.
2. **The L1 severity contract is broken by the ADR's own table.**
   - Decision 2 allows a high severity only for concealed text.
   - The table gives `direct_schema_injection` a high for chat-template tokens, which are plain text.
   - Fix: either widen the contract ("or a token with no benign use") or call this row out as an exception.
3. **The layer for `direct_tool_name_spoofing` is inconsistent.**
   - The ADR puts it in L2, with "Scan lookalikes" as evidence.
   - The skill lists "lookalike letters" under L1.
   - So the defense draws on two layers, which decision 1 says not to do.
   - Fix: add one explaining sentence, as the ADR already does for `indirect_argument_propagation`.
4. **D5 is already built.**
   - The Context lists redaction (D5) as not built, and item 4 of the order of work schedules it.
   - The base branch already ships it.
   - Fix: say D5 exists but the reference policy maps no severity to `redact`, and update item 4 to match.

## Should fix

5. **The "write two more variants" test is too broad.**
   - Rewording always beats a phrase rule, so taken literally the test rejects every phrase rule, yet the ADR keeps them in L1.
   - Fix: narrow the test to encoding and concealment.
6. **The unique-contribution rule has no tie-break.**
   - If two rules overlap completely, each has zero unique catches, so both get removed.
   - Fix: remove one rule at a time and recompute.
   - Also say whether off-by-default defenses count.
7. **The ADR is still Proposed, but the skill already enforces it.**
   - Fix: accept the ADR in this MR, or say in the MR that the skill changes depend on it.

## Nits

- **Timing figures (line 40):** no commit, script or hardware is named.
- **Skill heading:** `### Choose the layer by the evidence` sits as an H3 under the intro. Make it `## 0.` or move it into step 1.
- **"One edit away" names (decision 5):** this rule is likely to flag benign tools. Put it through decision 3's benign-cost bar first.
