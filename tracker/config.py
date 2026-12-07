from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Source(Settings):
    name: str = Field(min_length=1)
    url: str = Field(pattern=r"^https://")
    kind: Literal["feed", "page", "article"] = "feed"
    article_hosts: list[str] = []
    link_selector: str = "main article a[href]"
    body_selector: str = "article, main, [role=main]"

    @property
    def hosts(self) -> set[str]:
        return {urlsplit(self.url).hostname or "", *self.article_hosts}


class Config(Settings):
    group_name: str = Field(min_length=1, max_length=120)
    aliases: list[str]
    sources: list[Source] = Field(min_length=1)
    model: str = Field(min_length=1)
    max_articles_per_run: int = Field(ge=1)
    max_chars_per_article: int = Field(ge=100)
    brave_max_searches: int = Field(default=20, ge=0, le=20)
    model_workers: int = Field(default=3, ge=1, le=8)  # parallel article analyses (free tier: keep low)
    brave_results_per_search: int = Field(default=20, ge=1, le=20)
    lookback_days: int = Field(ge=1)
    user_agent: str
    request_interval_seconds: float = Field(ge=2)
    timeout_seconds: int = Field(ge=1)
    retries: int = Field(ge=0, le=4)
    database: Path
    draft_directory: Path
    attack_url: str = Field(pattern=r"^https://raw\.githubusercontent\.com/mitre/cti/")
    attack_cache: Path
    ics_attack_url: str | None = Field(
        default="https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json",
        pattern=r"^https://raw\.githubusercontent\.com/mitre/cti/")

    @field_validator("group_name", "model", "user_agent")
    @classmethod
    def single_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("Use a single line of printable text.")
        return value


def read_config(path: Path = Path("config.yaml")) -> Config:
    return Config.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
