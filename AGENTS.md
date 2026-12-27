# Rules for the coding agent (mini-edr)

Project: a Linux mini EDR (agent + backend + detection + response) with AI-based detection.
Single developer who must understand everything. Follow these rules always.

1. Read SPEC.md before any task. Never change the event schema or layer contracts without asking.
2. Do ONE milestone/task per prompt. Do not build ahead.
3. Every component gets unit tests (pytest) and a runnable demo/script.
4. Keep code simple and readable: small functions, type hints, short comments explaining WHY.
5. After finishing, reply with: what you built, how to run it, how to test it, and anything you were unsure about.
6. No secrets, datasets, or model files in git. Config goes in config files or env vars.
7. Python 3.11+. Dependencies go in requirements.txt with versions pinned.
8. If something in the task is ambiguous or risky, ask before assuming.
9. Dev machine is Parrot OS (Debian-based); the final target is Ubuntu Server 22.04. Never hard-code
   distro-specific paths or usernames; put them in config.
10. SAFETY: the responder (kill process, quarantine, firewall isolation) must default to DRY-RUN mode.
    Real actions only with an explicit --enforce flag. Never run destructive actions on the dev host by default.
11. Code lives in .py modules (agent/, backend/, ml/ ...), installed with `pip install -e .`. Notebooks never duplicate
    logic; they import it.
12. Every milestone ends with a notebook notebooks/Mx_<name>.ipynb that: explains the milestone in plain words
    (markdown cells), imports and runs the real code, shows real output (tables, plots), and ends with a
    "What to understand" cell. No infinite loops: live collection uses a time limit (e.g. 20 seconds).
13. ML work (exploration, features, training, evaluation) is done in notebooks under notebooks/modeling/. Reusable code goes
    in ml/*.py. Trained models are saved to models/ (gitignored) with a metadata JSON (data ID, features, metrics).
14. After EVERY task, update HISTORY.md: Current status, Milestone log, and any Data/Model/Experiment entries.
    Never delete old entries. Record sha256 for datasets and models.
15. Notebooks must pass "Restart & Run All" top to bottom, set random seeds, and keep outputs small.
