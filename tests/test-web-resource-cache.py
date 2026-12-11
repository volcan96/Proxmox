#!/usr/bin/env python3
"""Shared pvesh snapshot and inventory-validation memoization."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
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

    # Callers must not be able to mutate the shared snapshot.
    snapshot = web.proxmox_power_state_snapshot()
    snapshot.clear()
    assert web.proxmox_power_state_snapshot() == RESOURCES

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

print("web resource cache tests: PASS")
