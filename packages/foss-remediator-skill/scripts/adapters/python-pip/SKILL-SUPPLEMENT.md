# Python (pip / uv / poetry) Adapter Supplement

- Prefer constraint/pin bumps within the same major version in `requirements.txt` or `pyproject.toml` first.
- Use `pytest` with `fastapi.testclient.TestClient` or Flask `app.test_client()` for black-box Golden Master locking.
- Flag dynamic `importlib`, `getattr`, and `pickle` usages as `POTENTIALLY_REACHABLE` rather than false `UNREACHABLE`.
