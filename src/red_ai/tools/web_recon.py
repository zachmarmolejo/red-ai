"""Web technology fingerprinting and header analysis."""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Common security headers to check
SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
]

# Server/technology indicators in headers
TECH_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]


class WebReconTool:
    """Web reconnaissance: HTTP header analysis and technology fingerprinting."""

    @property
    def name(self) -> str:
        return "web_recon"

    @property
    def description(self) -> str:
        return (
            "Perform web reconnaissance on a URL: analyze HTTP headers, detect "
            "technologies, and assess security header posture."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL (e.g., https://example.com)",
                },
                "follow_redirects": {
                    "type": "boolean",
                    "description": "Follow HTTP redirects",
                    "default": True,
                },
            },
            "required": ["url"],
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Perform web recon on the target URL."""
        url: str = kwargs["url"]
        follow_redirects: bool = kwargs.get("follow_redirects", True)

        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        try:
            async with httpx.AsyncClient(
                timeout=20.0,
                follow_redirects=follow_redirects,
                verify=False,  # Allow self-signed certs for recon
            ) as client:
                response = await client.get(url)

            headers = dict(response.headers)
            technologies = self._detect_technologies(headers, response.text)
            security = self._analyze_security_headers(headers)

            return {
                "url": str(response.url),
                "status_code": response.status_code,
                "technologies": technologies,
                "security_headers": security,
                "interesting_headers": self._extract_interesting_headers(headers),
                "redirect_chain": (
                    [str(r.url) for r in response.history] if response.history else []
                ),
            }

        except httpx.ConnectError as e:
            return {"error": f"Connection failed: {e}", "url": url}
        except Exception as e:
            return {"error": f"Web recon failed: {e}", "url": url}

    def _detect_technologies(self, headers: dict[str, str], body: str) -> list[dict[str, str]]:
        """Detect web technologies from headers and response body."""
        techs: list[dict[str, str]] = []

        # Check technology headers
        for header in TECH_HEADERS:
            value = headers.get(header, "")
            if value:
                techs.append({"source": f"header:{header}", "value": value})

        # Check for common technology indicators in body
        body_lower = body.lower()
        indicators = {
            "WordPress": ["wp-content", "wp-includes", "wordpress"],
            "Drupal": ["drupal", "sites/default/files"],
            "Joomla": ["joomla", "/media/system/js"],
            "React": ["react", "_reactroot", "__next"],
            "Angular": ["ng-version", "angular"],
            "Vue.js": ["vue", "__vue__"],
            "jQuery": ["jquery"],
            "Bootstrap": ["bootstrap"],
            "ASP.NET": ["__viewstate", "aspnet"],
            "Laravel": ["laravel"],
            "Django": ["csrfmiddlewaretoken", "django"],
        }

        for tech, patterns in indicators.items():
            if any(pattern in body_lower for pattern in patterns):
                techs.append({"source": "body", "value": tech})

        return techs

    def _analyze_security_headers(self, headers: dict[str, str]) -> dict[str, Any]:
        """Analyze security header posture."""
        present: dict[str, str] = {}
        missing: list[str] = []

        for header in SECURITY_HEADERS:
            value = headers.get(header, "")
            if value:
                present[header] = value
            else:
                missing.append(header)

        total = len(SECURITY_HEADERS)
        score = len(present) / total * 100 if total > 0 else 0

        return {
            "present": present,
            "missing": missing,
            "score": round(score, 1),
            "grade": (
                "A"
                if score >= 80
                else "B"
                if score >= 60
                else "C"
                if score >= 40
                else "D"
                if score >= 20
                else "F"
            ),
        }

    def _extract_interesting_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Extract headers that reveal useful information."""
        interesting = {}
        interesting_names = [
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-generator",
            "x-runtime",
            "x-request-id",
            "x-amz-cf-id",
            "x-cache",
            "via",
            "x-cdn",
            "cf-ray",
            "x-varnish",
            "x-served-by",
        ]
        for name in interesting_names:
            value = headers.get(name, "")
            if value:
                interesting[name] = value
        return interesting
