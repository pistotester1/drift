# Evidence & Verification Standard

Every candidate finding must be reproducible from its recorded steps and evidence. The independent verifier must not trust the original claim.

- **Required candidate fields:** title, category, severity, confidence, endpoint/method/parameter, description, impact, reproduction steps, and at least one evidence item (Traffic-ID, Artifact-ID or note).
- **Confirmed:** verifier independently executes the reproduction/baseline and captures fresh evidence owned by the verifier role. No fresh evidence → cannot be confirmed.
- **Potential:** plausible weakness but full impact not demonstrated; explain the missing proof.
- **Inconclusive:** testing blocked (auth, state, unreachable). Never treated as fixed.
- **Falsified:** tested and not reproducible, expected behavior, or no security impact.
- Avoid duplicate findings: check fingerprints/candidates. Do not claim severity based on scanner output alone.
- Retests use fresh evidence and record `fixed`, `still_present`, `partial` or `inconclusive`, with a comparison to original behavior.
