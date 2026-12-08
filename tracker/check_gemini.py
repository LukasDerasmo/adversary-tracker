"""Optional live connection check from the manual workflow. No database writes."""
import logging

from .analysis import analyze, gemini, load_catalog, rollup
from .collect import Article
from .config import read_config


def main() -> None:
    cfg = read_config()
    url = "https://example.org/tracker-connection-check"
    text = ("This is a fictional training exercise. The analyst reviewed a training report. "
            "The team recorded the observations in a worksheet. A reviewer checked the source attribution.")
    article = Article("Connection check", url, "Fictional exercise", text, None, [])
    ask = gemini(cfg)
    def issue(kind: str, source: str, detail: str) -> None:
        logging.warning("Connection check rejected output: %s", kind)
    try:
        result = analyze(article, cfg, ask, load_catalog(cfg), issue)
        if not result or not rollup(ask, [{"url": url, "title": article.title, "cluster": result.cluster,
                                            "summary": result.summary}], issue)[1]:
            raise RuntimeError("The model response did not pass the evidence checks.")
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    print(f"Gemini connection verified: {cfg.model}; numbered-sentence analysis and story grouping passed. Synthetic input only.")


if __name__ == "__main__":
    main()
