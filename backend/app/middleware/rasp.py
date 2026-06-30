"""
ONGC Cybersecurity Platform - RASP Middleware
===============================================
Runtime Application Self-Protection middleware for FastAPI.
Inspects incoming requests for common attack patterns:
  - SQL Injection
  - Command Injection
  - Path Traversal
  - Deserialization attacks
  - Remote Code Execution (RCE) attempts
  - Unauthorized API access

Detected attacks are logged and fed into the correlation engine.
"""

import re
import json
import uuid
from datetime import datetime
from typing import Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
import logging

try:
    import structlog
    logger = structlog.get_logger(__name__)
except ImportError:
    logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════
# Attack Detection Patterns
# ═══════════════════════════════════════════════════════════════════

SQL_INJECTION_PATTERNS = [
    r"(\b(union|select|insert|update|delete|drop|alter|create|exec)\b.*\b(from|into|table|database|where)\b)",
    r"(--\s*$|/\*.*\*/)",
    r"(\bor\b\s+\d+\s*=\s*\d+)",
    r"(\band\b\s+\d+\s*=\s*\d+)",
    r"(union\s+all\s+select)",
    r"(sleep\s*\(\s*\d+\s*\))",
    r"(benchmark\s*\()",
    r"(load_file\s*\()",
    r"(into\s+outfile)",
]

COMMAND_INJECTION_PATTERNS = [
    r"(;|\||&&)\s*\b(cat|ls|pwd|whoami|id|uname|wget|curl|nc|ncat|bash|sh|cmd|powershell)\b",
    r"(\$\(|`)",
    r"(/etc/passwd|/etc/shadow|/proc/self)",
    r"(\bexec\s*\()",
    r"(\bsystem\s*\()",
    r"(\bpopen\s*\()",
    r"(\beval\s*\()",
]

PATH_TRAVERSAL_PATTERNS = [
    r"(\.\.[\\/])",
    r"(%2e%2e[\\/])",
    r"(%252e%252e[\\/])",
    r"(\.\.%2f)",
    r"(\.\.%5c)",
    r"(/etc/passwd|/etc/shadow|/windows/system32)",
]

DESERIALIZATION_PATTERNS = [
    r"(java\.lang\.Runtime)",
    r"(java\.lang\.ProcessBuilder)",
    r"(javax\.script\.ScriptEngine)",
    r"(__import__|pickle|cPickle|yaml\.load|marshal\.loads)",
    r"(ObjectInputStream|readObject)",
    r"(rO0ABX|aced0005)",  # Java serialized object markers
]

RCE_PATTERNS = [
    r"(\$\{jndi:)",       # Log4Shell
    r"(\$\{env:)",
    r"(<%.*%>)",           # Server-side template injection
    r"(\{\{.*\}\})",       # Template injection
    r"(__class__|__subclasses__|__builtins__)",  # Python sandbox escape
    r"(os\.system|subprocess\.call|subprocess\.Popen)",
]


class RASPMiddleware(BaseHTTPMiddleware):
    """
    Runtime Application Self-Protection middleware.
    Intercepts and inspects all incoming HTTP requests for attack indicators.
    """

    def __init__(self, app, rasp_store=None):
        super().__init__(app)
        self.rasp_store = rasp_store or []  # In-memory alert store
        self.attack_patterns = {
            "sql_injection": [re.compile(p, re.IGNORECASE) for p in SQL_INJECTION_PATTERNS],
            "command_injection": [re.compile(p, re.IGNORECASE) for p in COMMAND_INJECTION_PATTERNS],
            "path_traversal": [re.compile(p, re.IGNORECASE) for p in PATH_TRAVERSAL_PATTERNS],
            "deserialization": [re.compile(p, re.IGNORECASE) for p in DESERIALIZATION_PATTERNS],
            "rce": [re.compile(p, re.IGNORECASE) for p in RCE_PATTERNS],
        }
        # Whitelist paths that shouldn't trigger RASP (API docs, health checks)
        self.whitelist_paths = [
            "/docs", "/redoc", "/openapi.json", "/health",
            "/api/v1/rasp",  # Don't scan RASP alert retrieval
        ]

    async def dispatch(self, request: Request, call_next):
        """Inspect every request for attack patterns before routing."""
        # Honor config setting to completely bypass scanning if disabled
        from ..core.config import settings
        if not settings.RASP_ENABLED:
            return await call_next(request)

        # Skip whitelisted paths
        if any(request.url.path.startswith(wp) for wp in self.whitelist_paths):
            return await call_next(request)

        # Collect inspectable content
        inspectable = await self._extract_inspectable_content(request)

        # Scan for attacks
        for attack_type, patterns in self.attack_patterns.items():
            for pattern in patterns:
                for content_source, content in inspectable.items():
                    if pattern.search(content):
                        alert = self._create_alert(
                            attack_type=attack_type,
                            request=request,
                            matched_pattern=pattern.pattern,
                            content_source=content_source,
                            matched_content=content[:500],
                        )
                        self.rasp_store.append(alert)
                        logger.warning(
                            "RASP Alert",
                            attack_type=attack_type,
                            source_ip=request.client.host if request.client else "unknown",
                            path=request.url.path,
                        )
                        # Block the request for high-confidence attacks
                        if attack_type in ("sql_injection", "rce", "command_injection"):
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "error": "Request blocked by RASP",
                                    "alert_id": alert["id"],
                                    "attack_type": attack_type,
                                },
                            )

        return await call_next(request)

    async def _extract_inspectable_content(self, request: Request) -> dict:
        """Extract all inspectable content from the request."""
        content = {}

        # URL path and query string
        content["url"] = str(request.url)
        content["query"] = str(request.query_params)

        # Headers (selected)
        headers_to_check = ["user-agent", "referer", "cookie", "x-forwarded-for"]
        header_str = " ".join(
            request.headers.get(h, "") for h in headers_to_check
        )
        content["headers"] = header_str

        # Request body (for POST/PUT/PATCH)
        if request.method in ("POST", "PUT", "PATCH"):
            try:
                body = await request.body()
                content["body"] = body.decode("utf-8", errors="replace")[:10000]
            except Exception:
                content["body"] = ""

        return content

    def _create_alert(
        self,
        attack_type: str,
        request: Request,
        matched_pattern: str,
        content_source: str,
        matched_content: str,
    ) -> dict:
        """Create a structured RASP alert."""
        return {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "attack_type": attack_type,
            "severity": self._get_severity(attack_type),
            "source_ip": request.client.host if request.client else "unknown",
            "target_endpoint": str(request.url.path),
            "request_method": request.method,
            "payload": matched_content[:500],
            "matched_pattern": matched_pattern,
            "content_source": content_source,
            "user_agent": request.headers.get("user-agent", ""),
            "blocked": attack_type in ("sql_injection", "rce", "command_injection"),
            "fed_to_correlator": False,
            "username": None,
            "response_code": 403 if attack_type in ("sql_injection", "rce", "command_injection") else None,
            "details": {
                "method": request.method,
                "path": str(request.url.path),
                "query": str(request.query_params),
            },
        }

    @staticmethod
    def _get_severity(attack_type: str) -> str:
        """Map attack type to severity level."""
        severity_map = {
            "sql_injection": "critical",
            "command_injection": "critical",
            "rce": "critical",
            "deserialization": "high",
            "path_traversal": "high",
        }
        return severity_map.get(attack_type, "medium")
