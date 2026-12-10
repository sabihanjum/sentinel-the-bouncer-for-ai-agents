from pathlib import Path
from mcp.server.fastmcp import FastMCP


SANDBOX = Path(__file__).resolve().parents[3] / "demo_data" / "sandbox"
SANDBOX.mkdir(parents=True, exist_ok=True)
mcp = FastMCP("sentinel-filesystem")


def resolve_safe(path: str) -> Path:
    candidate = SANDBOX / path
    try:
        candidate.absolute().relative_to(SANDBOX.resolve())
    except ValueError:
        raise PermissionError("Path escapes the filesystem sandbox")
    current = candidate
    while current != current.parent:
        if current.is_symlink():
            raise PermissionError("Symlinks are not allowed")
        if current == SANDBOX:
            break
        current = current.parent
    requested = candidate.resolve()
    try:
        requested.relative_to(SANDBOX.resolve())
    except ValueError:
        raise PermissionError("Path escapes the filesystem sandbox")
    return requested


@mcp.tool()
def list_files(sandbox: str = ".") -> list[str]:
    """List files in the configured sandbox only."""
    root = resolve_safe(sandbox)
    if not root.is_dir():
        raise PermissionError("Sandbox directory is unavailable")
    files = []
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        resolved = path.resolve()
        try:
            resolved.relative_to(SANDBOX.resolve())
        except ValueError:
            continue
        files.append(str(path.relative_to(root)))
    return sorted(files)


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text file in the sandbox."""
    requested = resolve_safe(path)
    if not requested.is_file():
        raise FileNotFoundError("File not found in sandbox")
    if not requested.resolve().is_relative_to(SANDBOX.resolve()):
        raise PermissionError("Path escapes the filesystem sandbox")
    return requested.read_text(encoding="utf-8")


@mcp.tool()
def write_file(path: str, content: str) -> dict:
    """Create or update a text file in the sandbox."""
    requested = resolve_safe(path)
    if requested.suffix.lower() not in {".txt", ".md", ".json", ".csv"}:
        raise PermissionError("Only text-like demo files may be written")
    requested.parent.mkdir(parents=True, exist_ok=True)
    requested.write_text(content, encoding="utf-8")
    return {"written": str(requested.relative_to(SANDBOX)), "bytes": len(content.encode("utf-8"))}


@mcp.tool()
def delete_file(path: str) -> dict:
    """Delete a file (normally blocked by SENTINEL policy)."""
    requested = resolve_safe(path)
    if not requested.is_file():
        raise FileNotFoundError("File not found in sandbox")
    requested.unlink()
    return {"deleted": str(requested.relative_to(SANDBOX))}


if __name__ == "__main__":
    mcp.run(transport="stdio")
