"""Interface for external document agents that own their execution loop."""
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class StdioTool:
    command: str
    args: tuple[str, ...]


class ExternalDocumentAgent(Protocol):
    @property
    def events(self) -> list[dict]:
        """Sanitized events from the most recent read."""
        ...

    def check_config(self, tool: StdioTool) -> None: ...

    def read_document(self, tool: StdioTool, path: str) -> tuple[str, str]:
        """Return the MCP request ID and the document text."""
        ...
