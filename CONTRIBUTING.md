# Contributing to CheatDetector (Linux)

Thanks for helping! This is a small, focused tool — please keep changes in that spirit.

## Ground rules

- **Never add network access.** CheatDetector must never phone home, upload results,
  or download anything. PRs that add network calls will be rejected.
- **Read-only.** Don't modify anything outside `/tmp/mc-integrity-scanner/`
  (or `$TMPDIR/mc-integrity-scanner`).
- Stay compatible with Python 3.10+ and PySide6.
- Be ethical: this is for checking machines you own or are allowed to inspect.

## Running and testing

```bash
pip install -r requirements.txt
QT_QPA_PLATFORM=offscreen python3 -m cheatdetector --selftest
python3 -m unittest discover -s tests -v
```

Run a scan on a real instance (with a live game process if possible) before
opening a PR.

## Adding cheat signatures

Most useful contributions are new detections. They live at the top of
`cheatdetector/common.py`:

- `_BRAND_TABLE` — `Id`, `Rx` (regex), `Name`, `Cat`, `W` (weight), `Mem` (memory needles)
- `CheatConfigDirs` — config folders a cheat creates
- `LegitModRx` — allowlisted real mod ids (to reduce false positives)
- `AllowedDllRx` / `AllowedModulePathRx` — `.so` libraries expected in a game process
- `BenignExeRx` — executables that should not be flagged in history

Weights: `>=85` Critical, `>=60` High, `>=30` Medium, `<30` Info.

Include an example (file/name/memory string) in your PR so reviewers can verify.

## Reducing false positives

If you hit a false positive, open an issue with the **evidence line** and what
the file actually is. False-positive fixes are as valuable as new detections.

## Pull request checklist

- [ ] `python3 -m unittest discover -s tests -v` passes
- [ ] `QT_QPA_PLATFORM=offscreen python3 -m cheatdetector --selftest` succeeds
- [ ] The app launches and a scan runs end-to-end
- [ ] No network calls, no writes outside the temp bus
- [ ] README / signature docs updated if behavior changed

By contributing you agree your changes are licensed under the project's GNU Affero General Public License v3.0 (AGPL-3.0-only) license.
