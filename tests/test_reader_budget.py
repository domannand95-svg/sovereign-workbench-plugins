"""Measure what the descriptor consumed, including any buffered read-ahead."""
import hashlib
import os
from unittest.mock import patch

import pytest

from sovereign_plugins.contracts import PluginRequest


@pytest.mark.parametrize("cap", [32, 8192])
@pytest.mark.parametrize(
    "size_delta, append, short",
    [
        pytest.param(0, 0, False, id="exact"),
        pytest.param(1, 0, False, id="oversize-at-open"),
        pytest.param(0, 1, False, id="one-extra"),
        pytest.param(0, 2, False, id="two-extra"),
        pytest.param(0, 16384, False, id="large-growth"),
        pytest.param(None, 0, False, id="empty-eof"),
        pytest.param(-5, 0, True, id="short-then-eof"),
        pytest.param(0, 0, True, id="short-exact"),
        pytest.param(0, 16384, True, id="short-growth"),
    ],
)
def test_descriptor_budget(tmp_path, cap, size_delta, append, short):
    path = tmp_path / "input.bin"
    size = 0 if size_delta is None else cap + size_delta
    original = bytes(i % 251 for i in range(size))
    path.write_bytes(original)
    fdopen = os.fdopen
    calls = []
    starts = []

    class Meter:
        def __init__(self, fd, *args, **kwargs):
            self.file = fdopen(fd, *args, **kwargs)
            starts.append(os.lseek(fd, 0, os.SEEK_CUR))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.file.close()

        def fileno(self):
            return self.file.fileno()

        def read(self, n=-1):
            if not calls and append:
                with path.open("ab", buffering=0) as writer:
                    assert writer.write(b"x" * append) == append
            consumed = sum(length for _, length, _ in calls)
            assert 0 < n <= cap + 1 - consumed
            assert not calls or calls[-1][1] > 0, "read again after EOF"
            chunk = self.file.read(min(n, cap // 3) if short else n)
            calls.append((n, len(chunk), os.lseek(self.fileno(), 0, os.SEEK_CUR)))
            return chunk

    oversized = size + append > cap
    with patch.object(os, "fdopen", Meter), patch.object(hashlib, "sha256", wraps=hashlib.sha256) as digest:
        if oversized:
            with pytest.raises(ValueError, match="Input exceeds configured size limit"):
                PluginRequest.from_path(path, cap)
            digest.assert_not_called()
        else:
            request = PluginRequest.from_path(path, cap)
            digest.assert_called_once_with(original)

    assert starts == [0]
    if size > cap:
        assert not calls
        return
    assert calls
    assert calls[-1][2] == min(size + append, cap + 1)
    if not oversized:
        path.unlink()
        assert request.read_bytes() == original
        assert request.input_sha256 == hashlib.sha256(original).hexdigest()
