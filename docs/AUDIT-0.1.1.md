# v0.1.1 — declared-budget integrity audit

CERBERUS's role is **read-only evidence and advisory trust decisions**; it does not optimize context (ERGON) or copy/restore checkpoints (AION). It never authorizes untrusted data, runs commands or claims to detect every threat. Preserve the trusted-host authorization boundary.

The prior integrity check validated manifest limits, but a changed file larger than its declared size could consume the shared read allowance and interfere with later evidence checks. Verification now caps each read at its validated baseline size. A growing file returns `content-size-exceeds-baseline`; a same-size or smaller changed file remains a mismatch. A manifest's summed sizes are already capped. This keeps later files independently checkable and avoids loading oversized content. Three focused regression tests cover a growing file followed by another intact file, empty-file growth, and same-size changes. 29 tests passed locally and the 112 policy / 64 integrity contract cases were preserved. No detection accuracy or protection from privileged attackers is claimed.

Future evidence: benign/suspicious labeled fixtures with explicit false positives and negatives, independently reviewed host-side policy integrations, stress and filesystem boundary tests. No path into the private parent system.

# Continuous verification

GitHub Actions runs the project's original offline checks on push and pull request, accepts manual dispatch, and additionally schedules execution from the default branch at `23 11 * * *` UTC (approximately 07:23 in Mato Grosso). These checks run on standard public Linux runners, Python 3.10/3.12, with read-only permissions and pinned actions. No automatic publication, privileged tools or private data. No artifact or cache upload. Scheduled workflow runs are separate from the human/agent maintenance review; delayed or disabled schedules must not be mistaken for new passing evidence. GitHub notes schedules may be delayed or disabled after prolonged inactivity: [official workflow guidance](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).

Release decisions are based on actual CI results and documented, measurable improvements. No artificial activity, invented adoption, or broad novelty claims.
