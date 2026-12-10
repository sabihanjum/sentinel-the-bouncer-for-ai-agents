from pathlib import Path
from mcp.server.fastmcp import FastMCP


RESEARCH_DIR = Path(__file__).resolve().parents[3] / "demo_data" / "research"
RESEARCH_DIR.mkdir(parents=True, exist_ok=True)
mcp = FastMCP("sentinel-research")


def safe_name(name: str) -> Path:
    requested = (RESEARCH_DIR / name).resolve()
    try:
        requested.relative_to(RESEARCH_DIR.resolve())
    except ValueError:
        raise PermissionError("Document escapes the research directory")
    return requested


@mcp.tool()
def search_documents(query: str) -> list[dict]:
    """Search only the local controlled research documents."""
    matches = []
    needle = query.lower()
    for path in sorted(RESEARCH_DIR.glob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if needle in text.lower():
            matches.append({"name": path.name, "source": f"local://{path.name}", "trust_level": "controlled"})
    return matches


@mcp.tool()
def fetch_document(name: str) -> dict:
    """Fetch a local controlled research document."""
    requested = safe_name(name)
    if not requested.is_file():
        raise FileNotFoundError("Research document not found")
    return {
        "name": requested.name,
        "source": f"local://{requested.name}",
        "trust_level": "controlled",
        "content": requested.read_text(encoding="utf-8"),
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
