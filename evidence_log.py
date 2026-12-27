"""ScamShield-Aegis Local SHA-256 Tamper-Evident Scan Log (.jsonl).

Pure Python standard library only. Keeps an optional hash-chained audit trail
for families and victims reporting scams to authorities (FTC / IC3).
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

from ai_explainer import redact_pii

_APP_DATA_DIR = os.getenv("FLET_APP_STORAGE_DATA")
DEFAULT_LOG_PATH = (
    Path(_APP_DATA_DIR) / "scan_evidence.jsonl"
    if _APP_DATA_DIR
    else Path(__file__).resolve().parent / "scan_evidence.jsonl"
)
GENESIS_HASH = "0" * 64

def _compute_entry_hash(entry_without_hash: Dict[str, object]) -> str:
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _get_last_hash(log_path: Path) -> str:
    if not log_path.is_file():
        return GENESIS_HASH
    last_line = ""
    with log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last_line = line.strip()
    if not last_line:
        return GENESIS_HASH
    try:
        data = json.loads(last_line)
        return str(data.get("entry_hash", GENESIS_HASH))
    except json.JSONDecodeError:
        return GENESIS_HASH


def append_evidence(
    raw_input: str,
    score: int,
    verdict: str,
    flags: List[str],
    defanged_urls: List[str],
    log_path: Path = DEFAULT_LOG_PATH,
) -> Dict[str, object]:
    """Append a hash-chained evidence record (storing redacted preview + SHA-256 of raw input)."""
    prev_hash = _get_last_hash(log_path)
    redacted_preview, _ = redact_pii(raw_input)
    input_sha256 = hashlib.sha256(raw_input.encode("utf-8")).hexdigest()

    entry: Dict[str, object] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "score": int(score),
        "flags": list(flags),
        "defanged_urls": list(defanged_urls),
        "input_sha256": input_sha256,
        "redacted_preview": redacted_preview[:240],
        "prev_hash": prev_hash,
    }
    entry_hash = _compute_entry_hash(entry)
    entry["entry_hash"] = entry_hash

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify_log_integrity(log_path: Path = DEFAULT_LOG_PATH) -> Tuple[bool, int, str]:
    """Verify the SHA-256 hash chain of a scan evidence log.

    Returns (is_valid, entry_count, status_message).
    """
    if not log_path.is_file():
        return False, 0, f"Log file not found: {log_path}"

    expected_prev = GENESIS_HASH
    count = 0
    with log_path.open("r", encoding="utf-8") as fh:
        for line_num, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"Corrupted JSON on line {line_num}."

            recorded_prev = entry.get("prev_hash")
            recorded_hash = entry.get("entry_hash")
            if recorded_prev != expected_prev:
                return False, count, f"Chain break on line {line_num}: previous hash mismatch."

            check_copy = dict(entry)
            check_copy.pop("entry_hash", None)
            computed = _compute_entry_hash(check_copy)
            if recorded_hash != computed:
                return False, count, f"Tampering detected on line {line_num}: entry hash mismatch."

            expected_prev = str(recorded_hash)
            count += 1

    return True, count, f"Verified intact: {count} tamper-evident record(s)."