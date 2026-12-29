"""Pydantic schemas for knowledge search and MCP tool catalog endpoints."""

from pydantic import BaseModel


class KnowledgeChunk(BaseModel):
    chunk_id: str
    source_title: str
    section: str
    product_hint: str
    score: float
    excerpt: str


class KnowledgeSearchResponse(BaseModel):
    query: str
    product_filter: str | None
    backend: str
    results: list[KnowledgeChunk]
    notice: str | None = None
    disclaimer: str


class MCPToolEntry(BaseModel):
    name: str
    description: str
    parameters: dict[str, str]


class ObservabilityStatus(BaseModel):
    enabled: bool
    provider: str
    host: str | None


class MCPToolCatalogResponse(BaseModel):
    server_name: str
    tools: list[MCPToolEntry]
    observability: ObservabilityStatus
