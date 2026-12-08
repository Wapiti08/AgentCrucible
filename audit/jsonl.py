"""Exclusive JSONL persistence with fail-closed write semantics.

Serializers must return one JSON value followed by a single LF. Flush makes
writes visible to readers; it is not an fsync durability guarantee.
"""
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Generic, Self, TypeVar


class AuditWriteError(RuntimeError):
    """The audit record could not be stored reliably."""


RecordT = TypeVar("RecordT")


class JsonlAuditWriter(Generic[RecordT]):
    def __init__(
        self, path: Path, *, serializer: Callable[[RecordT], str],
    ) -> None:
        if not callable(serializer):
            raise TypeError("serializer must be callable.")
        self._serializer = serializer
        self._failed = False

        try:
            self._stream = path.open(
                # exclusive creation model, failed if exists
                mode="x",
                encoding="utf-8",
                newline="\n",
            )
        except OSError as exc:
            raise AuditWriteError(
                "Unable to create the audit file."
            ) from exc

    def write(self, record: RecordT) -> None:

        self.ensure_available()

        try:
            line = self._serializer(record)
            # The serializer owns JSON encoding; the writer enforces one line.
            if (
                not isinstance(line, str)
                or not line.endswith("\n")
                or not line[:-1].strip()
                or "\n" in line[:-1]
                or "\r" in line
            ):
                raise ValueError("Serializer must return one nonblank LF-terminated line.")

            written = self._stream.write(line)
            if written != len(line):
                raise OSError("Incomplete audit record write.")

            self._stream.flush()

        except Exception as exc:
            self._failed = True
            raise AuditWriteError(
                "Unable to write the audit record."
            ) from exc

    def ensure_available(self) -> None:
        if self._stream.closed or self._failed:
            raise AuditWriteError("The audit writer is unavailable.")

    def close(self) -> None:
        if self._stream.closed:
            return

        try:
            self._stream.close()
        except OSError as exc:
            self._failed = True
            raise AuditWriteError(
                "Unable to close the audit file."
            ) from exc

    def __enter__(self) -> Self:
        self.ensure_available()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
