"""Run a built-in plugin in a child process with operating-system limits.

The child gets the already hashed bytes on stdin and returns one JSON result. It never
opens the original path. This bounds memory, CPU, time, processes and output. It is not a
sandbox: the child still runs as this user, and it does not restrict network access.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .bounded_worker import MIB, Limits, WorkerLimitExceeded, run_bounded
from .contracts import PluginRequest, PluginResult, canonical_json

MAX_RESULT_BYTES = 16 * MIB
DEFAULT_LIMITS = Limits(seconds=60, memory_bytes=1024 * MIB, stdout_bytes=MAX_RESULT_BYTES)
# Office conversion loads large models, so it needs more of everything.
OFFICE_LIMITS = Limits(seconds=300, memory_bytes=4096 * MIB, stdout_bytes=MAX_RESULT_BYTES, processes=16)
OFFICE_SUFFIXES = (".docx", ".pptx")
# Docling's maths library reserves memory for every thread. Linux counts reserved memory
# against the limit, so on a machine with many threads the converter could not start.
OFFICE_ENVIRONMENT = {"OPENBLAS_NUM_THREADS": "1"}
_FIELDS = {"plugin_id", "plugin_version", "input_sha256", "status", "findings", "artifacts",
           "requested_actions", "errors"}

inside_worker = False


def limits_for(suffix: str) -> Limits:
    return OFFICE_LIMITS if suffix.casefold() in OFFICE_SUFFIXES else DEFAULT_LIMITS


def run_isolated(plugin_id: str, request: PluginRequest, limits: Limits | None = None) -> PluginResult:
    """Run one built-in plugin. A stopped or failed child is an incomplete result, not a crash."""
    from .registry import default_registry

    manifest = default_registry().get(plugin_id).manifest
    data = request.read_bytes()
    call = json.dumps({"plugin": plugin_id, "name": request.path.name, "sha256": request.input_sha256,
                       "options": request.options, "path": [entry for entry in sys.path if entry]})
    package_root = str(Path(__file__).resolve().parent.parent)
    command = [sys.executable, "-I", "-B", "-c", _CHILD, package_root, call]
    empty = PluginResult(plugin_id, manifest.version, request.input_sha256)
    office = request.path.suffix.casefold() in OFFICE_SUFFIXES
    env = {**os.environ, **OFFICE_ENVIRONMENT} if office else None
    try:
        done = run_bounded(command, limits or limits_for(request.path.suffix), env=env, stdin=data)
    except WorkerLimitExceeded as exc:
        return _stopped(empty, "WorkerLimitExceeded", exc.limit)
    if done.returncode:
        return _stopped(empty, "WorkerFailed", "memory, cpu or process")
    return _parse(done.stdout, empty)


def _stopped(result: PluginResult, error: str, limit: str) -> PluginResult:
    result.errors.append(error)
    result.artifacts.append({"kind": "worker_limit", "complete": False, "limit": limit})
    return result


def _parse(payload: bytes, expected: PluginResult) -> PluginResult:
    try:
        value = json.loads(payload.decode("utf-8"))
        if not isinstance(value, dict) or set(value) != _FIELDS | {"contract_version", "authority"}:
            raise ValueError
        result = PluginResult(**{name: value[name] for name in _FIELDS})
        lists: list[Any] = [result.findings, result.artifacts, result.requested_actions, result.errors]
        if (value["contract_version"] != "sovereign.plugin.result.v1" or value["authority"] != "none"
                or result.status != "candidate" or not all(isinstance(item, list) for item in lists)
                or (result.plugin_id, result.plugin_version, result.input_sha256)
                != (expected.plugin_id, expected.plugin_version, expected.input_sha256)):
            raise ValueError
        return result
    except (ValueError, RecursionError):
        raise ValueError("Plugin worker returned an invalid result") from None


_CHILD = "import sys; sys.path.insert(0, sys.argv[1]); from sovereign_plugins.isolation import _main; _main(sys.argv[2])"


def _main(call: str) -> None:
    global inside_worker
    inside_worker = True
    request = json.loads(call)
    sys.path.extend(entry for entry in request["path"] if entry not in sys.path)
    from .registry import default_registry

    result = default_registry().get(request["plugin"]).run(PluginRequest(
        Path(request["name"]), request["sha256"], request["options"], sys.stdin.buffer.read()))
    sys.stdout.buffer.write(canonical_json(result.to_dict()).encode("utf-8"))
    sys.stdout.buffer.flush()
