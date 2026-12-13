"""Request bodies accepted by the dashboard API."""

from pydantic import BaseModel


class ScanRequest(BaseModel):
    url: str
    modules: list[str]
    auto: bool = False  # chain follow-on modules from what discovery finds


class AIReportRequest(BaseModel):
    scan_id: str
    report_type: str = "executive"
    language: str = "en"
    opt_in_external_ai: bool = False


class SettingsUpdate(BaseModel):
    timeout: int
    rate_limit: int
    concurrent_requests: int
    waf_evasion: bool | None = False
    ua_rotation: bool | None = True
    ssl_verification: bool | None = True


class NmapRequest(BaseModel):
    target: str
    profile: str = "quick"


class GobusterRequest(BaseModel):
    target: str
    wordlist: str | None = None
    extensions: str = "php,asp,aspx,jsp,html,js,txt"


class WordlistRequest(BaseModel):
    target: str
    min_length: int = 4
    max_length: int = 20


class NucleiRequest(BaseModel):
    target: str
    severity: str = "critical,high,medium,low"
    tags: str | None = None


class FFufRequest(BaseModel):
    target: str
    wordlist: str | None = None
    threads: int = 20


class PlaybookRunRequest(BaseModel):
    url: str
    scope: list[str] = []


class LicenseActivateRequest(BaseModel):
    token: str
