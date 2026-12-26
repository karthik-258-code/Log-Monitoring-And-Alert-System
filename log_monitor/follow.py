"""Follow a growing log file, like ``tail -F``."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Iterator


def follow(path: Path, from_start: bool = False, interval: float = 0.5,
           keep_going: Callable[[], bool] = lambda: True) -> Iterator[str]:
    """Yield complete lines as they are written.

    The file is reopened on each check, so log rotation works and the file is never locked.
    """
    info = path.stat()
    file_id, position = info.st_ino, 0 if from_start else info.st_size

    while keep_going():
        try:
            info = path.stat()
            if info.st_ino != file_id or info.st_size < position:  # rotated or emptied
                file_id, position = info.st_ino, 0
            data = b""
            if info.st_size > position:
                with path.open("rb") as file:
                    file.seek(position)
                    data = file.read()
        except FileNotFoundError:
            data = b""  # between rotation steps
        # Leave a half-written last line for the next check.
        complete = data[: data.rfind(b"\n") + 1]
        position += len(complete)
        for line in complete.split(b"\n")[:-1]:
            yield line.decode("utf-8", errors="replace")
        time.sleep(interval)
