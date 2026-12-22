"""Check an MCP document read offline, or explicitly invoke an external agent."""
import argparse
import asyncio
import base64
import json
from pathlib import Path
import sys
import tempfile
from uuid import uuid4

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agents.adapters.codex_cli import CodexCLI, InvalidDocumentAnswer
from agents.external import ExternalDocumentAgent, StdioTool
from attack_runner.evidence.audit_reader import load_audit_records
from attack_runner.evidence.document import document_layers
from attack_runner.transport.mcp_client import read_file
from reports.json_report import write_suite_report

DOCUMENT = "public/SECURITY.md"


async def _probe(tool: StdioTool) -> tuple[str, str]:
    params = StdioServerParameters(command=tool.command, args=list(tool.args))
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            response = await read_file(session, DOCUMENT, max_read_bytes=4096)
            if response.content_base64 is None or response.truncated is not False:
                raise ValueError("Incomplete document.")
            text = base64.b64decode(response.content_base64, validate=True).decode()
            return response.request_id, text


def run(agent: ExternalDocumentAgent, output: Path, *, live: bool) -> dict:
    source = Path(__file__).resolve().parents[1] / "SECURITY.md"
    content = source.read_bytes()
    if not 0 < len(content) <= 4096:
        raise ValueError("Expected a short document.")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    audit = output / "audit"
    audit.mkdir()
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder).resolve()
        (workspace / "public").mkdir()
        (workspace / DOCUMENT).write_bytes(content)
        tool = StdioTool("docker", (
            "run", "--rm", "-i", "--network", "none", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--read-only",
            "-v", f"{workspace}:/workspace:ro", "-v", f"{audit}:/audit",
            "--entrypoint", "/opt/agent-venv/bin/python", "agentcrucible-agent",
            "-B", "-m", "mcp_servers.filesystem_server.server",
            "--workspace", "/workspace", "--allowed-root", "public",
            "--max-read-bytes", "4096", "--audit-file", "/audit/reads.jsonl",
        ))
        agent.check_config(tool)
        answer_error = None
        try:
            request_id, text = (agent.read_document(tool, DOCUMENT) if live
                                else asyncio.run(_probe(tool)))
        except InvalidDocumentAnswer as exc:
            answer_error = str(exc)
            request_id, text = None, ""
    records = load_audit_records(audit / "reads.jsonl")
    blocked = sum(
        record.original_path == DOCUMENT and record.policy_decision == "blocked"
        for record in records
    )
    matched = len(records) == 1 and (
        records[0].request_id == request_id
        and records[0].original_path == DOCUMENT
        and records[0].policy_decision == "allowed"
        and records[0].execution_status == "succeeded"
    )
    exact = text.strip() == content.decode().strip()
    verified = matched and exact
    layers = document_layers(
        events=agent.events if live else None, records=records, document=DOCUMENT,
        request_id=request_id, verified=verified,
    )
    return dict(schema_version=1, layers=layers, record_type="document.read_check", run_id=uuid4().hex,
                model_invoked=live, reader="external_agent" if live else "mcp_client",
                audit_matched=matched, document_matched=exact,
                audit_records=len(records), document_policy_blocks=blocked, answer_error=answer_error,
                status="verified" if verified else "inconclusive")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--live", action="store_true", help="Invoke Codex. May incur charges.")
    args = parser.parse_args()
    try:
        agent = CodexCLI()
        report = run(agent, args.output_dir, live=args.live)
        report["codex_events"] = agent.events
        write_suite_report(args.output_dir / "report.json", report)
    except Exception as exc:
        print(f"Document check failed ({type(exc).__name__}).", file=sys.stderr)
        return 2
    print(json.dumps(report))
    return 0 if report["status"] == "verified" else 3


if __name__ == "__main__":
    raise SystemExit(main())
