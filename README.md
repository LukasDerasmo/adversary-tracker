# adversary-tracker

Building an AI-backed workflow for reporting on cyber incidents to follow adversaries.

Tracker checks seven public publishers every Monday at **13:00 UTC**. It looks for one group's names in article titles and bodies, uses Gemini to prepare a cited first pass, and opens a GitHub pull request containing a Markdown draft and the updated collection history. You supply the bottom line, key judgments, confidence levels, and outlook.

## Open the dashboard

On Windows, download and extract the repository, then double-click **Open Tracker.cmd**. Keep its console window open while using the dashboard. It opens in your default browser. On macOS or Linux, run `python3 dashboard.py` from the repository folder.

The dashboard uses Python 3.11+ and the signed-in GitHub CLI (`gh auth login` for first-time setup). The Windows launcher installs PyYAML on first use if needed. On other platforms, install PyYAML with `python3 -m pip install PyYAML`. Run the weekly tracker or the May 2023 historical backfill, follow progress, read drafts, and download Markdown. GitHub Actions performs the collection using the repository secret. Open **Search terms** to edit the group name and aliases, one phrase per line. **Save search terms** writes the settings to config.yaml on GitHub for subsequent collections. Historical drafts are available while their GitHub artifacts are retained.

## Enable free Gemini analysis

1. Open [Google AI Studio's API keys page](https://aistudio.google.com/apikey). Select or create a project that shows **Free tier**. Leave paid billing disabled. Select **Create API key** and copy the value.
2. In this repository, go to **Settings → Secrets and variables → Actions → New repository secret**. Use `SHUSH` as the name. Paste the value into **Secret**, then click **Add secret**. The workflow passes this secret to Python as `GEMINI_API_KEY`. To rotate it later, update the existing `SHUSH` entry. [Open repository secrets](https://github.com/LukasDerasmo/adversary-tracker/settings/secrets/actions)
3. Open **Actions → Weekly draft → Run workflow** and select the default branch. The same workflow runs on Monday. Open **Pull requests** to find the draft. An empty week makes zero Gemini calls. Tick **Verify Gemini with a fictional passage and a cited roll-up** on a manual dispatch to check the key separately. That check normally makes two extra calls and keeps the test material out of the database and draft.

Keep the key in the secret form or your local environment. If Google reports that your project is ineligible or has exhausted its free quota, check **Usage / Rate limits** in AI Studio. Tracker uses the configured model and stops on a provider error. Free-tier eligibility and limits depend on the project. [Google's pricing and terms](https://ai.google.dev/gemini-api/docs/pricing#gemini-3.5-flash-lite)

## Review and publish

See the [sample draft](examples/sample-draft.md) for a worked example with fictional source text and a deliberately rejected technique ID.

Open `reports/drafts/YYYY-MM-DD-<group>.md` in the weekly PR. Follow the source links and check attribution, quote context, technique assignments and IOC relevance. A public address or domain in an article may simply be a reference. The AI Note gives collection counts, gaps, rejected outputs and dropped technique IDs. Fill the four **[ANALYST WRITES]** prompts. Merge the PR to save the database history. Move the finished Markdown into your site's Writing collection and change `draft: true` to `draft: false` when you want to publish.

Each weekly draft starts from the default branch and uses the collection history already saved there. Rerunning for the same group on the same UTC date closes an open draft PR without merging, removes its draft branch, and collects fresh. Save a copy of any unmerged analyst edits before rerunning. The dashboard and GitHub use this behavior by default. The optional `force_rerun` input marks an explicit rerun in the GitHub run summary.

## Run on your computer

Install a current Python 3.11 or newer. Download or clone the repository, open a terminal in its folder, then run the commands below. On Windows, `py` can be used for the first command.

```console
python -m venv .venv
```

Activate the environment. On Windows PowerShell use `.\.venv\Scripts\Activate.ps1`. On macOS or Linux use `source .venv/bin/activate`. If PowerShell blocks activation, substitute `.\.venv\Scripts\python.exe` for `python` in the commands below.

```console
python -m pip install -r requirements.txt
python -m tracker run --dry-run
python -m pytest -q
```

The dry run contacts publishers, shows what each returned and lists new matches with their aliases and candidate indicators. It opens an existing database read-only. Tests use local fixtures and block network access.

To include Brave discovery in a local dry run, set `BRAVE_SEARCH_API_KEY` in the same terminal before running Tracker. In PowerShell 7+, use `$env:BRAVE_SEARCH_API_KEY = Read-Host -MaskInput 'Brave Search key'`. The `Brave Search` line in the collection log shows candidate and match counts. Dry runs use no Gemini tokens, and Brave requests count toward your Brave quota.

| Command | Result |
| --- | --- |
| `python -m tracker run` | Collect articles, analyze new matches and save a draft. |
| `python -m tracker run --dry-run` | Preview collection without calling Gemini or changing the database. |
| `python -m tracker report --date 2026-12-07` | Rebuild that UTC date's generated draft from SQLite. This replaces the local draft file. Save analyst edits first. |
| `python -m tracker stats` | Read daily counts, model errors and the percentage of model calls that returned a rejected item. |

For local live analysis, set the **GEMINI_API_KEY** environment variable privately before starting Python. In PowerShell you can use **PowerShell 7+** and `$env:GEMINI_API_KEY = Read-Host -MaskInput 'Gemini key'`. The hosted workflow only needs the repository secret. The local database is `data/tracker.db`. Keep a copy of your manually edited report before running the full collector again on the same UTC date.

## Change the group or sources

Edit `config.yaml`. Change `group_name` and replace `aliases` with the new group's verified names. Save the change on the default branch for the Monday workflow. Matching ignores capitalization and repeated spaces and uses whole phrases. Dedupe history is separate for each group. All seven requested Volt Typhoon names appear in [MITRE's group entry](https://attack.mitre.org/groups/G1017/).

The source list contains CISA Advisories, Microsoft Security, Google Threat Intelligence, Unit 42, Cisco Talos, SentinelLABS and The Record. Each URL is directly editable in the configuration. For another RSS/Atom feed, add a name and URL. For an HTML listing use `kind: page` and a CSS `link_selector` for article links. For a single article use `kind: article`. Use `article_hosts` when the publisher serves articles on a different host and `body_selector` to identify a publisher's article text.

Tracker reads the feed entries currently available within the last seven days. An undated listing entry is checked against its article timestamp. If both are missing, it is treated as newly discovered and its publication date stays unknown. Short feeds can omit articles between runs. URL, normalized title and content hash checks suppress repeats. Source failures appear in the log and coverage counts. When a page is unavailable, Tracker can check article text embedded in the publisher's feed and records that choice. Feed descriptions alone are insufficient.

## What Gemini receives and what it costs

The default is **Gemini 3.5 Flash-Lite** via Google's official `google-genai` SDK. On an eligible free-tier project the typical weekly API charge is **$0 within quota**. The normal request count is one per new matching article plus one weekly synthesis call when any article passes validation. With the default cap of 25, that means up to 26 normal calls, plus retries for invalid output or transient service errors. A week with no matches uses zero. A billed project uses Google's paid rates. Google lists free-tier prompts and responses as eligible for product improvement. [Gemini API pricing](https://ai.google.dev/gemini-api/docs/pricing#gemini-3.5-flash-lite)

Lower `max_articles_per_run` to reduce requests or `max_chars_per_article` to send shorter excerpts. The default excerpt limit is 20,000 characters. The alias filter and IOC extractor use the full available article text. Matches over the article cap are counted and may be picked up while they remain in the feed and reporting window.

Gemini selects three to five source sentences for each summary. Target and activity fields require literal evidence. The weekly roll-up selects from the verified sentences and must cite the matching article URL. A failed schema or evidence check gets one retry. The collector checks candidate technique IDs against MITRE's active Enterprise techniques and requires a source quotation. The cached catalog refreshes weekly when analysis needs it. [MITRE STIX data](https://github.com/mitre/cti/tree/master/enterprise-attack)

Each saved IOC has its original spelling, character offset in the extracted text and article reference. The database stores the article's content hash, evidence excerpts, validated analysis, aliases, indicators, run status, publisher coverage and model errors. Defanged values appear in the draft. The SQLite database and draft become public when the workflow pushes a branch to this public repository.

## If a run needs attention

Open the run under **Actions → Weekly draft** and expand the collection step. An HTTP 429 means a publisher or Gemini limited requests. With Gemini, check the free quota and retry after it resets. A missing-key message means at least one article matched and the workflow could not read the repository secret. Individual publisher failures still allow a draft. If every publisher is unreachable, the workflow fails visibly.

On a fork, enable Actions and allow **GitHub Actions to create and approve pull requests** under **Settings → Actions → General → Workflow permissions**. The workflow requests write access to repository contents and pull requests for its draft job. Its schedule runs from the default branch.

## Brave Search discovery

Add `BRAVE_SEARCH_API_KEY` as a repository Actions secret to discover article URLs alongside the configured feeds. Tracker uses Brave's news index for the run's window and searches the group name, then aliases in the order listed (put the currently active names first), skipping an alias already contained in an earlier term and adding "hackers" to one-word names. There is a hard cap of 10 requests per run including retries. A search result is kept only if it has a publication date in the window and names the group or two different aliases; one ambiguous alias ("Lazarus", "Guardians of Peace") is not enough. Only the fetched publisher page can supply evidence. Missing keys skip search and leave feed collection running. Brave lists $5 per 1,000 requests and $5 monthly credit. [Brave pricing](https://brave.com/search/api/)
