#!/usr/bin/env python3
"""Shared pvesh snapshot and inventory-validation memoization."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web-ui"))
SPEC = importlib.util.spec_from_file_location("uu_web_resource_cache", ROOT / "web-ui" / "server.py")
web = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(web)

RESOURCES = [
    {"type": "storage", "id": "storage/pve1/local"},
    {"type": "qemu", "vmid": 101, "node": "pve1", "status": "running"},
    {"type": "node", "node": "pve1", "status": "online"},
    {"type": "lxc", "vmid": 200, "node": "pve1", "status": "stopped"},
    {"type": "sdn", "id": "sdn/pve1/localnetwork"},
]

with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    counter = work / "calls"
    pvesh = work / "pvesh"
    pvesh.write_text(
        "#!/usr/bin/env bash\n"
        f"printf 'x' >> {counter}\n"
        f"cat <<'JSON'\n{json.dumps(RESOURCES)}\nJSON\n",
        encoding="utf-8",
    )
    pvesh.chmod(pvesh.stat().st_mode | stat.S_IXUSR)
    os.environ["PATH"] = f"{work}:{os.environ['PATH']}"

    def calls():
        return len(counter.read_text()) if counter.exists() else 0

    # Inventory keeps the legacy shape: nodes first, then qemu/lxc only.
    inventory = web.proxmox_inventory_snapshot()
    assert [item["type"] for item in inventory] == ["node", "qemu", "lxc"], inventory
    # Power state and a second inventory read reuse the same snapshot.
    assert web.proxmox_power_state_snapshot() == RESOURCES
    assert web.proxmox_inventory_snapshot() == inventory
    assert calls() == 1, calls()

    # The snapshot expires after the TTL.
    web._PVESH_RESOURCES_CACHE["at"] = time.monotonic() - web.PVESH_RESOURCES_TTL - 1
    web.proxmox_power_state_snapshot()
    assert calls() == 2, calls()

    # Callers must not be able to mutate the shared snapshot or nested dicts.
    snapshot = web.proxmox_power_state_snapshot()
    snapshot[1]["status"] = "mutated"
    snapshot.clear()
    fresh_snapshot = web.proxmox_power_state_snapshot()
    assert fresh_snapshot == RESOURCES, fresh_snapshot
    assert fresh_snapshot[1]["status"] == "running", fresh_snapshot[1]

    # Single-flight refresh: concurrent callers on an expired cache run pvesh once.
    slow_counter = work / "slow-calls"
    pvesh.write_text(
        "#!/usr/bin/env bash\n"
        f"printf 'x' >> {slow_counter}\n"
        "sleep 0.15\n"
        f"cat <<'JSON'\n{json.dumps(RESOURCES)}\nJSON\n",
        encoding="utf-8",
    )
    pvesh.chmod(pvesh.stat().st_mode | stat.S_IXUSR)
    web._PVESH_RESOURCES_CACHE["at"] = 0.0
    web._PVESH_RESOURCES_CACHE["failed_at"] = 0.0
    results = []
    threads = [
        threading.Thread(target=lambda: results.append(web.proxmox_power_state_snapshot()))
        for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    slow_calls = len(slow_counter.read_text()) if slow_counter.exists() else 0
    assert slow_calls == 1, slow_calls
    assert len(results) == 3 and all(r == RESOURCES for r in results), results

    # Negative failure backoff: failed pvesh does not stampede within failure TTL.
    fail_counter = work / "fail-calls"
    pvesh.write_text(
        "#!/usr/bin/env bash\n"
        f"printf 'x' >> {fail_counter}\n"
        "echo 'pvesh unavailable' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    pvesh.chmod(pvesh.stat().st_mode | stat.S_IXUSR)
    web._PVESH_RESOURCES_CACHE["at"] = 0.0
    web._PVESH_RESOURCES_CACHE["failed_at"] = 0.0
    web._PVESH_RESOURCES_CACHE["data"] = None
    assert web.proxmox_power_state_snapshot() is None
    assert web.proxmox_power_state_snapshot() is None
    fail_calls = len(fail_counter.read_text()) if fail_counter.exists() else 0
    assert fail_calls == 1, fail_calls
    web._PVESH_RESOURCES_CACHE["failed_at"] = time.monotonic() - web.PVESH_RESOURCES_FAILURE_TTL - 1
    assert web.proxmox_power_state_snapshot() is None
    fail_calls = len(fail_counter.read_text()) if fail_counter.exists() else 0
    assert fail_calls == 2, fail_calls

    # Inventory validation: verdicts are memoized per content + validator.
    runs = work / "validator-runs"
    validator = work / "validator.sh"
    validator.write_text(
        f"printf 'x' >> {runs}\n"
        "grep -q bad \"$1\" && { echo 'bad inventory' >&2; exit 1; }\nexit 0\n",
        encoding="utf-8",
    )

    def validator_runs():
        return len(runs.read_text()) if runs.exists() else 0

    web.validate_inventory_text("[a]\nhost=x\n", validator)
    web.validate_inventory_text("[a]\nhost=x\n", validator)
    assert validator_runs() == 1, validator_runs()
    for _ in range(2):
        try:
            web.validate_inventory_text("bad\n", validator)
        except ValueError as error:
            assert str(error) == "bad inventory", error
        else:
            raise AssertionError("invalid inventory accepted")
    assert validator_runs() == 2, validator_runs()
    # Changing the validator invalidates cached verdicts.
    validator.write_text(validator.read_text() + "# changed\n", encoding="utf-8")
    web.validate_inventory_text("[a]\nhost=x\n", validator)
    assert validator_runs() == 3, validator_runs()

    # LRU eviction keeps recently used entries instead of flushing the entire cache.
    web._INVENTORY_VALIDATION_CACHE.clear()
    hot_text = "[hot]\nhost=1\n"
    web.validate_inventory_text(hot_text, validator)
    before_fill = validator_runs()
    for idx in range(web._INVENTORY_VALIDATION_LIMIT):
        web.validate_inventory_text(f"[entry-{idx}]\nhost={idx}\n", validator)
        if idx == web._INVENTORY_VALIDATION_LIMIT // 2:
            # Touch hot_text so it stays ahead of the oldest entry.
            web.validate_inventory_text(hot_text, validator)
    after_fill = validator_runs()
    assert after_fill - before_fill == web._INVENTORY_VALIDATION_LIMIT, (before_fill, after_fill)
    web.validate_inventory_text(hot_text, validator)
    assert validator_runs() == after_fill, (validator_runs(), after_fill)

print("web resource cache tests: PASS")
