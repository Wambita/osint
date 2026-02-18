"""Username presence and profile intelligence collection."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


PLATFORMS: dict[str, str] = {
    "GitHub": "https://github.com/{username}",
    "GitLab": "https://gitlab.com/{username}",
    "Reddit": "https://www.reddit.com/user/{username}",
    "Twitter": "https://x.com/{username}",
    "Instagram": "https://www.instagram.com/{username}/",
    "PyPI": "https://pypi.org/user/{username}/",
}


@dataclass
class UsernameProfile:
    found: bool
    url: str
    bio: str | None = None
    followers: int | None = None
    activity_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UsernameLookupResult:
    username: str
    profiles: dict[str, UsernameProfile]
    summary: str
    sources: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "profiles": {k: v.to_dict() for k, v in self.profiles.items()},
            "summary": self.summary,
            "sources": self.sources,
        }


def _check_profile(url: str, timeout: int = 10) -> bool:
    request = Request(url, headers={"User-Agent": "osint-master/1.0"})
    try:
        with urlopen(request, timeout=timeout) as response:  # nosec B310
            return 200 <= response.status < 400
    except HTTPError as exc:
        return 200 <= exc.code < 400
    except URLError:
        return False


def _github_enrichment(username: str, timeout: int = 10) -> dict[str, Any]:
    request = Request(
        f"https://api.github.com/users/{username}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "osint-master/1.0"},
    )
    try:
        with urlopen(request, timeout=timeout) as response:  # nosec B310
            if response.status != 200:
                return {}
            data = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, ValueError):
        return {}

    return {
        "bio": data.get("bio"),
        "followers": data.get("followers"),
        "activity_status": f"Last updated profile at {data.get('updated_at')}" if data.get("updated_at") else None,
    }


def lookup_username(username: str) -> UsernameLookupResult:
    normalized = username.lstrip("@")
    profiles: dict[str, UsernameProfile] = {}

    for platform, url_template in PLATFORMS.items():
        url = url_template.format(username=normalized)
        found = _check_profile(url)
        profiles[platform] = UsernameProfile(found=found, url=url)

    gh_data = _github_enrichment(normalized)
    if profiles["GitHub"].found and gh_data:
        profiles["GitHub"].bio = gh_data.get("bio")
        profiles["GitHub"].followers = gh_data.get("followers")
        profiles["GitHub"].activity_status = gh_data.get("activity_status")

    found_platforms = [name for name, profile in profiles.items() if profile.found]
    summary = (
        f"Found on {len(found_platforms)} platforms: {', '.join(found_platforms)}"
        if found_platforms
        else "No public profiles detected on configured platforms"
    )

    return UsernameLookupResult(
        username=normalized,
        profiles=profiles,
        summary=summary,
        sources=["Platform public web profiles", "GitHub Users API"],
    )
