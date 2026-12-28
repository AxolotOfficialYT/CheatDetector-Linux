"""Scan orchestration; writes run.log, findings.jsonl and summary.json to the bus."""

import json
import os
import time
import traceback

from .common import (
    ScanCancelled,
    reset_state,
    send_log,
    state,
)
from .scan_files import scan_deleted_recovery, scan_history, scan_loose_files, scan_trash
from .scan_instance import scan_instance
from .scan_process import scan_process


def run_scan(instance_dir, pid, options, bus_path, admin=False, cancel_event=None):
    reset_state(bus_path=bus_path, admin=admin, cancel_event=cancel_event)
    started = time.time()

    send_log("Scan started " + time.strftime("%Y-%m-%d %H:%M:%S"))
    if admin:
        send_log("Root: full deleted-file recovery available")
    else:
        send_log("Not root: full deleted-file recovery disabled", "warn")

    try:
        if options.get("Instance") and instance_dir:
            try:
                scan_instance(instance_dir)
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"Instance scan failed: {e}", "error")

        if options.get("Process") and pid and int(pid) > 0:
            try:
                scan_process(
                    int(pid),
                    deep_strings=bool(options.get("DeepStrings")),
                    class_histogram=bool(options.get("Histogram")),
                    no_memory=not bool(options.get("Memory")),
                )
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"Process scan failed: {e}", "error")

        if options.get("Deleted"):
            try:
                scan_trash(instance_dir)
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"Trash scan failed: {e}", "error")

        if options.get("Prefetch"):
            try:
                scan_history(instance_dir)
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"History scan failed: {e}", "error")

        if options.get("LooseFiles"):
            try:
                scan_loose_files(instance_dir)
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"File scan failed: {e}", "error")

        if options.get("Ntfs"):
            try:
                scan_deleted_recovery(
                    full=bool(options.get("FullMft")), instance_dir=instance_dir
                )
            except ScanCancelled:
                raise
            except Exception as e:  # noqa: BLE001
                send_log(f"Deleted-file scan failed: {e}", "error")
    except ScanCancelled:
        send_log("Scan cancelled", "warn")
        return None

    findings = list(state["Findings"])
    max_weight = max((int(f["Weight"]) for f in findings), default=0)
    score = min(100, max_weight)

    risk = "Clean"
    if any(int(f["Weight"]) >= 85 for f in findings):
        risk = "Critical"
    elif any(int(f["Weight"]) >= 60 for f in findings):
        risk = "High"
    elif any(int(f["Weight"]) >= 30 for f in findings):
        risk = "Medium"
    elif any(int(f["Weight"]) >= 15 for f in findings):
        risk = "Low"

    summary = {
        "Total": len(findings),
        "Critical": sum(1 for f in findings if f["Severity"] == "Critical"),
        "High": sum(1 for f in findings if f["Severity"] == "High"),
        "Medium": sum(1 for f in findings if f["Severity"] == "Medium"),
        "Low": sum(1 for f in findings if f["Severity"] == "Low"),
        "Info": sum(1 for f in findings if f["Severity"] == "Info"),
        "Score": score,
        "Risk": risk,
        "Seconds": int(time.time() - started),
    }

    try:
        with open(os.path.join(bus_path, "summary.json"), "w", encoding="ascii") as f:
            json.dump(summary, f, separators=(",", ":"))
    except OSError:
        pass
    send_log(
        f"Scan finished in {summary['Seconds']}s - {summary['Total']} finding(s), risk: {risk}",
        "done",
    )
    return summary


def worker_entry(instance_dir, pid, options, bus_path, admin, cancel_event):
    try:
        run_scan(instance_dir, pid, options, bus_path, admin, cancel_event)
    except Exception:  # noqa: BLE001
        send_log("Fatal: " + traceback.format_exc(limit=1).strip().splitlines()[-1], "error")
