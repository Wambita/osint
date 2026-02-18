from pathlib import Path

from src.main import _persist_result


def test_persist_result_creates_output(tmp_path: Path) -> None:
    file_path = tmp_path / "nested" / "result.json"
    payload = {"type": "ip_lookup", "data": {"ip": "8.8.8.8"}}

    created = _persist_result(str(file_path), payload)

    assert created.exists()
    assert '"8.8.8.8"' in created.read_text(encoding="utf-8")
