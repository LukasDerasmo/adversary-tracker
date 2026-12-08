"""The comparison: a plain LLM web search (Gemini grounded on Google Search), scored against the
same gold file with the same rules as the tool.

The question is the one an analyst would type. Its answer is split into stories at "### "
headings; each story's sources are the pages Google grounding cites for that part of the answer.
A story counts for a gold story if a cited page is one of the gold URLs, or if the story text
names all the terms of one of the gold story's match lists (the same rule the tool gets).
Two things the tool guarantees by construction are measured here, not assumed:
- does a cited page name the group at all, and
- is each sentence of the answer found word for word in a cited page.
"""
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from .analysis import canon, sentences
from .collect import block_text, match_aliases
from .evaluate import Gold, norm_url, pct

QUESTION = ("Today is {day}. What has the threat actor {group} (also tracked as {aliases}) been reported doing in "
            "the last {days} days, from {start} to {day}? List every distinct news story, vendor report or government "
            "action from that period. For each, write a line starting with '### ' giving a short title and the "
            "publication date as YYYY-MM-DD, then two or three sentences on what happened, citing your sources.")


@dataclass
class Answer:
    text: str
    chunks: list[str]                      # cited page URLs (grounding redirects resolved)
    supports: list[tuple[str, list[int]]]  # (answer segment text, chunk indexes)
    queries: list[str] = field(default_factory=list)
    tokens: int = 0


def resolve(uri: str, user_agent: str) -> str:
    """Grounding cites pages through a Google redirect; follow one hop to the publisher URL."""
    if not (urlsplit(uri).hostname or "").endswith("vertexaisearch.cloud.google.com"):
        return uri
    try:
        response = requests.get(uri, allow_redirects=False, timeout=15, headers={"User-Agent": user_agent})
        return response.headers.get("Location") or uri
    except requests.RequestException:
        return uri


def ask_grounded(model: str, question: str, user_agent: str) -> Answer:
    from google import genai
    from google.genai import types
    with genai.Client(api_key=os.environ["GEMINI_API_KEY"], vertexai=False) as client:
        response = client.models.generate_content(
            model=model, contents=question,
            config=types.GenerateContentConfig(tools=[types.Tool(google_search=types.GoogleSearch())]))
    candidate = response.candidates[0]
    meta = candidate.grounding_metadata
    chunks = [resolve(c.web.uri, user_agent) if c.web and c.web.uri else "" for c in (meta.grounding_chunks or [])] if meta else []
    supports = [(s.segment.text or "", list(s.grounding_chunk_indices or []))
                for s in (meta.grounding_supports or [])] if meta else []
    usage = response.usage_metadata
    return Answer(response.text or "", chunks, supports, list(meta.web_search_queries or []) if meta else [],
                  usage.total_token_count if usage and usage.total_token_count else 0)


def stories(answer: Answer) -> list[dict]:
    """One dict per '### ' block: title, stated date, text and the URLs cited inside it."""
    blocks = re.split(r"(?m)^#{2,4} ", answer.text)[1:]
    found = []
    for block in blocks:
        title = block.splitlines()[0].strip()
        stated = re.search(r"\d{4}-\d{2}-\d{2}", title) or re.search(r"\d{4}-\d{2}-\d{2}", block)
        urls = {answer.chunks[i] for segment, idx in answer.supports if segment and segment in block
                for i in idx if i < len(answer.chunks) and answer.chunks[i]}
        urls |= set(re.findall(r"https?://[^\s)\]>\"']+", block))
        found.append({"title": title, "date": stated[0] if stated else None, "text": block.strip(), "urls": sorted(urls)})
    return found


def page_text(url: str, user_agent: str) -> str | None:
    try:
        response = requests.get(url, timeout=20, headers={"User-Agent": user_agent})
        if response.status_code != 200 or "html" not in response.headers.get("Content-Type", "html"):
            return None
        soup = BeautifulSoup(response.content, "html.parser")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        # The tool's own text extraction, with line breaks relaxed so a sentence split by layout still counts.
        return canon(" ".join(block_text(soup.body or soup).split()))
    except requests.RequestException:
        return None


def score(gold: Gold, found: list[dict], start: date, end: date, negatives: list[re.Pattern],
          fetch=page_text, user_agent: str = "") -> dict:
    names = [gold.group, *gold.aliases]
    pages: dict[str, str | None] = {}
    hit_stories: set[str] = set()
    rows = []
    relevant = sentences_total = sentences_verbatim = named = negatives_cited = 0
    for story in found:
        ids = sorted({g.id for g in gold.stories
                      if any(g.matches(u, "") for u in story["urls"]) or g.matches("", story["text"])})
        hit_stories.update(ids)
        labels = [gold.labels.get(norm_url(u)) for u in story["urls"]]
        stated = date.fromisoformat(story["date"]) if story["date"] else None
        in_window = stated is None or start <= stated <= end
        # A story is judged on what it reports; a weak source it also cites (Wikipedia) is counted
        # separately, the way the tool's kept articles are judged one by one.
        cites_negative = [u for u in story["urls"] if any(p.search(u) for p in negatives)]
        negative = bool(cites_negative) and len(cites_negative) == len(story["urls"])
        if ids and in_window:
            verdict, ok = "gold: " + ", ".join(ids), True
        elif any(l and l.get("relevant") for l in labels) and in_window and not negative:
            verdict, ok = "relevant (labeled)", True
        elif not in_window:
            verdict, ok = f"outside the window ({stated})", False
        elif negative:
            verdict, ok = "cites only negatives", False
        else:
            verdict, ok = "UNLABELED (counted as not relevant until reviewed)", False
        relevant += ok
        for url in story["urls"]:
            if url not in pages:
                pages[url] = fetch(url, user_agent)
        texts = [pages[u] for u in story["urls"] if pages.get(u)]
        names_group = any(match_aliases(t, names) for t in texts)
        named += names_group
        claims = sentences(story["text"].split("\n", 1)[1] if "\n" in story["text"] else "")
        verbatim = sum(1 for s in claims if any(" ".join(canon(s).split()) in t for t in texts))
        sentences_total += len(claims)
        sentences_verbatim += verbatim
        negatives_cited += len(cites_negative)
        rows.append({**story, "verdict": verdict, "relevant": ok, "source_names_group": names_group,
                     "sentences": len(claims), "verbatim": verbatim,
                     "sources_readable": f"{len(texts)}/{len(story['urls'])}"})
    return {"recall": len(hit_stories) / len(gold.stories) if gold.stories else 0.0,
            "found": sorted(hit_stories), "precision": relevant / len(found) if found else 0.0,
            "stories": len(found), "relevant": relevant, "named": named,
            "sentences": sentences_total, "verbatim": sentences_verbatim, "negatives_cited": negatives_cited,
            "rows": rows}


def compare(gold: Gold, tool: dict, runs: list[tuple[Answer, dict]], model: str) -> str:
    def mean(key: str) -> float:
        return sum(r[key] for _, r in runs) / len(runs) if runs else 0.0
    out = [f"# Tool vs plain LLM search: {gold.group}", "",
           f"Plain search: `{model}` with Google Search grounding, asked once per sample "
           f"({len(runs)} samples), the same question an analyst would type. Same gold file and scoring rules.", "",
           "| Measure | Tool | Plain LLM search (mean) | Samples |", "| --- | --- | --- | --- |",
           f"| Recall (gold stories found) | {tool['recall_value']:.0%} | {mean('recall'):.0%} | "
           + ", ".join(f"{r['recall']:.0%}" for _, r in runs) + " |",
           f"| Precision (items about the group, in window) | {tool['precision_value']:.0%} | {mean('precision'):.0%} | "
           + ", ".join(f"{r['precision']:.0%}" for _, r in runs) + " |",
           "| Sentences found word for word in a cited source | 100% (enforced) | "
           + pct(sum(r["verbatim"] for _, r in runs), sum(r["sentences"] for _, r in runs)) + " | "
           + ", ".join(pct(r["verbatim"], r["sentences"]) for _, r in runs) + " |",
           "| Items whose cited source names the group | 100% (enforced) | "
           + pct(sum(r["named"] for _, r in runs), sum(r["stories"] for _, r in runs)) + " | "
           + ", ".join(pct(r["named"], r["stories"]) for _, r in runs) + " |",
           f"| Negative sources cited (Wikipedia, profiles) | {tool.get('negatives', 0)} kept | "
           + str(sum(r["negatives_cited"] for _, r in runs)) + " cited | "
           + ", ".join(str(r["negatives_cited"]) for _, r in runs) + " |",
           f"| Validated ATT&CK IDs and IOCs | yes | no | |", ""]
    for n, (answer, result) in enumerate(runs, 1):
        missed = [s.id for s in gold.stories if s.id not in result["found"]]
        out += [f"## Sample {n}: {result['stories']} stories, {answer.tokens} tokens, searches: "
                + "; ".join(answer.queries[:8]), "", "| Story | Date | Verdict | Names group | Verbatim | Sources |",
                "| --- | --- | --- | --- | --- | --- |"]
        out += [f"| {r['title'][:90]} | {r['date'] or '—'} | {r['verdict']} | {'yes' if r['source_names_group'] else 'no'} | "
                f"{r['verbatim']}/{r['sentences']} | {r['sources_readable']} |" for r in result["rows"]]
        out += ["", "Missed gold stories: " + (", ".join(missed) or "none"), ""]
    return "\n".join(out)


def run(gold: Gold, tool: dict, model: str, day: date, days: int, negatives: list[re.Pattern], user_agent: str,
        out: Path, samples: int = 3) -> str:
    start = day - timedelta(days=days)
    question = QUESTION.format(day=day, group=gold.group, aliases=", ".join(gold.aliases[:12]), days=days, start=start)
    runs = []
    out.mkdir(parents=True, exist_ok=True)
    for n in range(samples):
        answer = ask_grounded(model, question, user_agent)
        if not stories(answer):
            # A broken response (run 47948563219: the answer "0", no searches) is not the search's
            # best effort; ask once more before scoring it.
            answer = ask_grounded(model, question, user_agent)
        result = score(gold, stories(answer), start, day, negatives, user_agent=user_agent)
        (out / f"search-sample-{n + 1}.json").write_text(json.dumps(
            {"question": question, "answer": answer.text, "chunks": answer.chunks, "queries": answer.queries,
             "result": {k: v for k, v in result.items()}}, indent=1, default=str), encoding="utf-8")
        runs.append((answer, result))
    text = compare(gold, tool, runs, model)
    (out / "tool-vs-search.md").write_text(text, encoding="utf-8")
    return text
