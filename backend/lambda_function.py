import concurrent.futures
import hashlib
import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.config import Config

TABLE_NAME = os.environ.get("TABLE_NAME", "git-cred")
BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "anthropic.claude-3-haiku-20240307-v1:0")
GEMINI_API_KEY = os.environ.get(
    "GEMINI_API_KEY",
    "",
).strip()
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()

dynamodb = boto3.resource("dynamodb", region_name="ap-south-1")
table = dynamodb.Table(TABLE_NAME)
bedrock = boto3.client(
    "bedrock-runtime",
    region_name="ap-south-1",
    config=Config(connect_timeout=4, read_timeout=10, retries={"max_attempts": 1}),
)

LOCK_OR_GENERATED_PATTERNS = (
    r"(^|/)package-lock\.json$",
    r"(^|/)yarn\.lock$",
    r"(^|/)pnpm-lock\.yaml$",
    r"(^|/)poetry\.lock$",
    r"(^|/)Pipfile\.lock$",
    r"(^|/)Cargo\.lock$",
    r"(^|/)go\.sum$",
    r"(^|/)composer\.lock$",
    r"(^|/)Gemfile\.lock$",
    r"\.min\.(js|css)$",
    r"(^|/)(dist|build|vendor|node_modules)/",
    r"\.snap$",
    r"\.map$",
)

EXT_LANGUAGE_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "React (JSX)",
    ".ts": "TypeScript",
    ".tsx": "React (TSX)",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".c": "C",
    ".h": "C/C++ Header",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".sol": "Solidity",
    ".sql": "SQL",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".tf": "Terraform",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".md": "Markdown",
    ".dockerfile": "Docker",
}

SECURITY_RULES = [
    (
        "HIGH",
        "Hardcoded Secret / API Key Pattern",
        re.compile(
            r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|"
            r"(api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd)\s*[:=]\s*['\"][A-Za-z0-9_\-\/+=]{12,}['\"])",
            re.I,
        ),
    ),
    (
        "HIGH",
        "Dynamic Code Execution (eval/exec)",
        re.compile(r"\b(eval|exec)\s*\("),
    ),
    (
        "HIGH",
        "Shell Injection Risk (shell=True)",
        re.compile(r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True"),
    ),
    (
        "MEDIUM",
        "DOM XSS Sink (innerHTML / dangerouslySetInnerHTML)",
        re.compile(r"(\.innerHTML\s*=|dangerouslySetInnerHTML)"),
    ),
    (
        "MEDIUM",
        "TLS Certificate Verification Disabled",
        re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
    ),
    (
        "MEDIUM",
        "Potential SQL String Interpolation",
        re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}(\%s|\{\s*[a-zA-Z0-9_]+\s*\}|\+\s*[a-zA-Z_])", re.I),
    ),
    (
        "LOW",
        "Unsafe YAML Loader",
        re.compile(r"yaml\.load\s*\((?![^)]*SafeLoader)"),
    ),
]


class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return int(obj) if obj % 1 == 0 else float(obj)
        return super().default(obj)


def to_dynamodb(val):
    """Recursively convert floats to Decimal so DynamoDB never raises TypeError."""
    if isinstance(val, bool):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return Decimal("0")
        return Decimal(str(round(val, 4)))
    if isinstance(val, dict):
        return {str(k): to_dynamodb(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [to_dynamodb(v) for v in val]
    return val


def response(status_code, payload):
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type,Authorization",
        },
        "body": json.dumps(payload, cls=DecimalEncoder),
    }


def github_request(path, accept="application/vnd.github+json", timeout=10):
    url = f"https://api.github.com{path}"
    headers = {
        "Accept": accept,
        "User-Agent": "git-cred-verifier/2.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return raw if "diff" in accept else json.loads(raw)
    except urllib.error.HTTPError as he:
        remaining = he.headers.get("X-RateLimit-Remaining")
        if he.code == 403 and remaining == "0":
            raise RuntimeError(
                "GitHub API unauthenticated rate limit reached (60 req/hr). Add a GITHUB_TOKEN environment variable in Lambda."
            )
        raise


def parse_pr_url(pr_url):
    match = re.search(r"github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)", pr_url.strip())
    if not match:
        raise ValueError("Invalid GitHub Pull Request URL. Expected format: https://github.com/owner/repo/pull/123")
    return match.group(1), match.group(2), int(match.group(3))


def is_lock_or_generated(filename):
    return any(re.search(pat, filename, re.I) for pat in LOCK_OR_GENERATED_PATTERNS)


def classify_file(filename):
    lower = filename.lower()
    base = os.path.basename(lower)
    if is_lock_or_generated(filename):
        return "generated_lock"
    if (
        re.search(r"(^|/)(test|tests|__tests__|spec|specs|e2e)/", lower)
        or re.search(r"(\.test\.|\.spec\.|_test\.|^test_)", base)
    ):
        return "test"
    if lower.endswith((".md", ".rst", ".txt", ".adoc")) or "docs/" in lower or base.startswith("readme"):
        return "docs"
    if (
        lower.endswith((".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".tf", ".hcl", ".env.example"))
        or base in ("dockerfile", "makefile", "procfile", ".gitignore", ".dockerignore")
        or ".github/" in lower
    ):
        return "config_infra"
    return "production"


def detect_language(filename):
    base = os.path.basename(filename).lower()
    if base == "dockerfile" or base.startswith("dockerfile."):
        return "Docker"
    if base == "makefile":
        return "Makefile"
    _, ext = os.path.splitext(base)
    return EXT_LANGUAGE_MAP.get(ext, "Other")


def analyze_files_metadata(pr_files):
    category_counts = {"production": 0, "test": 0, "config_infra": 0, "docs": 0, "generated_lock": 0}
    category_lines = {"production": 0, "test": 0, "config_infra": 0, "docs": 0, "generated_lock": 0}
    lang_lines = {}
    file_summaries = []
    file_diffs = []

    for f in pr_files:
        fname = f.get("filename", "")
        status = f.get("status", "modified")
        adds = int(f.get("additions", 0))
        dels = int(f.get("deletions", 0))
        changes = adds + dels
        cat = classify_file(fname)
        lang = detect_language(fname)

        category_counts[cat] += 1
        category_lines[cat] += changes
        if cat != "generated_lock":
            lang_lines[lang] = lang_lines.get(lang, 0) + changes

        file_summaries.append({
            "filename": fname,
            "status": status,
            "category": cat,
            "language": lang,
            "additions": adds,
            "deletions": dels,
            "ignored_noise": cat == "generated_lock",
        })

        patch = f.get("patch") or ""
        if patch and cat != "generated_lock" and len(file_diffs) < 14:
            file_diffs.append({
                "filename": fname,
                "status": status,
                "category": cat,
                "language": lang,
                "additions": adds,
                "deletions": dels,
                "patch": patch[:2800],
                "truncated": len(patch) > 2800,
            })

    total_lang_lines = sum(lang_lines.values()) or 1
    languages = [
        {
            "language": lang,
            "lines": lines,
            "pct": round((lines / total_lang_lines) * 100, 1),
        }
        for lang, lines in sorted(lang_lines.items(), key=lambda x: x[1], reverse=True)
    ][:6]

    prod_lines = category_lines["production"]
    test_lines = category_lines["test"]
    test_ratio_pct = round((test_lines / (prod_lines + test_lines)) * 100, 1) if (prod_lines + test_lines) > 0 else 0.0

    return {
        "category_counts": category_counts,
        "category_lines": category_lines,
        "languages": languages,
        "test_ratio_pct": test_ratio_pct,
        "effective_lines_changed": sum(v for k, v in category_lines.items() if k != "generated_lock"),
        "noise_lines_excluded": category_lines["generated_lock"],
        "file_summaries": file_summaries[:50],
        "file_diffs": file_diffs,
    }


def scan_security_and_hygiene(pr_files):
    findings = []
    seen = set()
    error_handling_files = set()
    test_assertion_files = set()
    todo_count = 0

    for f in pr_files:
        fname = f.get("filename", "")
        cat = classify_file(fname)
        patch = f.get("patch") or ""
        if not patch or cat == "generated_lock":
            continue

        current_line = 0
        for raw_line in patch.splitlines():
            hunk_match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw_line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
                continue
            if raw_line.startswith("+++") or raw_line.startswith("---"):
                continue
            if raw_line.startswith("+"):
                added = raw_line[1:]
                if re.search(r"\b(try\s*:|except\b|catch\s*\(|raise\s+|throw\s+new\b|if\s+err\s*!=\s*nil)", added):
                    error_handling_files.add(fname)
                if cat == "test" and re.search(r"\b(assert|expect\(|toEqual|toBe|pytest|unittest|describe\(|it\()", added):
                    test_assertion_files.add(fname)
                if re.search(r"\b(TODO|FIXME|HACK|XXX)\b", added):
                    todo_count += 1

                for severity, label, pattern in SECURITY_RULES:
                    if cat == "test" and severity != "HIGH":
                        continue
                    if pattern.search(added):
                        key = (fname, label)
                        if key not in seen:
                            seen.add(key)
                            findings.append({
                                "severity": severity,
                                "rule": label,
                                "file": fname,
                                "line": current_line,
                                "snippet": added.strip()[:120],
                            })
                current_line += 1
            elif not raw_line.startswith("-"):
                current_line += 1

    return {
        "findings": findings[:12],
        "error_handling_files": sorted(error_handling_files)[:10],
        "test_assertion_files": sorted(test_assertion_files)[:10],
        "todo_count": todo_count,
    }


def extract_contributors(owner, repo, pr_number, pr_author, commits, pr_files):
    non_merge_commits = [c for c in commits if len(c.get("parents") or []) <= 1]
    merge_commit_count = len(commits) - len(non_merge_commits)
    target_commits = non_merge_commits if non_merge_commits else commits

    verified_commits = 0
    conventional_commits = 0
    unique_authors = set()
    commit_log = []

    for c in target_commits:
        author_obj = c.get("author") or {}
        commit_info = c.get("commit") or {}
        user = author_obj.get("login") or (commit_info.get("author") or {}).get("name") or pr_author
        msg_first = (commit_info.get("message") or "").splitlines()[0][:110]
        is_verified = bool((commit_info.get("verification") or {}).get("verified", False))

        unique_authors.add(user)
        if is_verified:
            verified_commits += 1
        if re.match(r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([^)]+\))?!?:", msg_first, re.I):
            conventional_commits += 1

        commit_log.append({
            "sha": (c.get("sha") or "")[:8],
            "author": user,
            "message": msg_first,
            "verified": is_verified,
            "date": (commit_info.get("author") or {}).get("date", ""),
        })

    contrib_map = {}

    # Fast exact path for single-author PRs (saves 10+ GitHub API calls and guarantees 100% file accuracy)
    if len(unique_authors) == 1:
        sole_user = next(iter(unique_authors))
        eff_adds = eff_dels = raw_adds = raw_dels = test_lines = 0
        touched_files = []
        for f in pr_files:
            fname = f.get("filename", "")
            a = int(f.get("additions", 0))
            d = int(f.get("deletions", 0))
            cat = classify_file(fname)
            raw_adds += a
            raw_dels += d
            if cat != "generated_lock":
                eff_adds += a
                eff_dels += d
                if fname not in touched_files:
                    touched_files.append(fname)
            if cat == "test":
                test_lines += a + d

        contrib_map[sole_user] = {
            "username": sole_user,
            "commits": len(target_commits),
            "verified_commits": verified_commits,
            "additions": eff_adds,
            "deletions": eff_dels,
            "raw_additions": raw_adds,
            "raw_deletions": raw_dels,
            "test_lines": test_lines,
            "files": touched_files[:10],
        }
    else:
        # Multi-contributor PR: fetch up to 15 non-merge commits in parallel for true per-author diff ownership
        sampled = target_commits[:15]

        def fetch_commit_detail(commit_obj):
            sha = commit_obj.get("sha", "")
            detail = github_request(f"/repos/{owner}/{repo}/commits/{sha}", timeout=8)
            return commit_obj, detail

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(fetch_commit_detail, c) for c in sampled]
            for fut in concurrent.futures.as_completed(futures):
                try:
                    c, detail = fut.result()
                except Exception:
                    continue
                author_obj = c.get("author") or {}
                commit_info = c.get("commit") or {}
                user = author_obj.get("login") or (commit_info.get("author") or {}).get("name") or pr_author
                is_verified = bool((commit_info.get("verification") or {}).get("verified", False))

                entry = contrib_map.setdefault(
                    user,
                    {
                        "username": user,
                        "commits": 0,
                        "verified_commits": 0,
                        "additions": 0,
                        "deletions": 0,
                        "raw_additions": 0,
                        "raw_deletions": 0,
                        "test_lines": 0,
                        "files": [],
                    },
                )
                entry["commits"] += 1
                if is_verified:
                    entry["verified_commits"] += 1

                for f in detail.get("files") or []:
                    fname = f.get("filename", "")
                    a = int(f.get("additions", 0))
                    d = int(f.get("deletions", 0))
                    cat = classify_file(fname)
                    entry["raw_additions"] += a
                    entry["raw_deletions"] += d
                    if cat != "generated_lock":
                        entry["additions"] += a
                        entry["deletions"] += d
                        if fname and fname not in entry["files"]:
                            entry["files"].append(fname)
                    if cat == "test":
                        entry["test_lines"] += a + d

    total_effective = sum(v["additions"] + v["deletions"] for v in contrib_map.values())
    total_raw = sum(v["raw_additions"] + v["raw_deletions"] for v in contrib_map.values()) or 1

    contributors = []
    for data in contrib_map.values():
        eff = data["additions"] + data["deletions"]
        raw = data["raw_additions"] + data["raw_deletions"]
        share = (eff / total_effective) * 100 if total_effective > 0 else (raw / total_raw) * 100
        data["share_pct"] = round(share, 1)
        data["files"] = data["files"][:10]
        contributors.append(data)

    contributors.sort(key=lambda x: (x["additions"] + x["deletions"], x["commits"]), reverse=True)

    hygiene = {
        "total_commits": len(commits),
        "non_merge_commits": len(target_commits),
        "merge_commits_excluded": merge_commit_count,
        "verified_commits": verified_commits,
        "conventional_commits": conventional_commits,
        "conventional_pct": round((conventional_commits / len(target_commits)) * 100, 1) if target_commits else 0.0,
    }
    return contributors, hygiene, commit_log[:12]


def extract_review_and_ci_signals(owner, repo, pr_number, head_sha):
    reviews_summary = {"total_reviews": 0, "approvals": 0, "changes_requested": 0, "reviewers": []}
    ci_summary = {"total_checks": 0, "passed": 0, "failed": 0, "pending": 0, "status": "unavailable"}

    def get_reviews():
        return github_request(f"/repos/{owner}/{repo}/pulls/{pr_number}/reviews?per_page=50", timeout=8)

    def get_checks():
        if not head_sha:
            return None
        return github_request(f"/repos/{owner}/{repo}/commits/{head_sha}/check-runs?per_page=30", timeout=8)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_rev = pool.submit(get_reviews)
        f_ci = pool.submit(get_checks)

        try:
            rev_list = f_rev.result() or []
            reviewers = set()
            for r in rev_list:
                state = (r.get("state") or "").upper()
                user = (r.get("user") or {}).get("login")
                if user:
                    reviewers.add(user)
                if state == "APPROVED":
                    reviews_summary["approvals"] += 1
                elif state == "CHANGES_REQUESTED":
                    reviews_summary["changes_requested"] += 1
            reviews_summary["total_reviews"] = len(rev_list)
            reviews_summary["reviewers"] = sorted(reviewers)[:8]
        except Exception:
            pass

        try:
            ci_data = f_ci.result() or {}
            runs = ci_data.get("check_runs") or []
            passed = failed = pending = 0
            for run in runs:
                concl = (run.get("conclusion") or "").lower()
                st = (run.get("status") or "").lower()
                if st != "completed":
                    pending += 1
                elif concl in ("success", "neutral", "skipped"):
                    passed += 1
                else:
                    failed += 1
            ci_summary["total_checks"] = len(runs)
            ci_summary["passed"] = passed
            ci_summary["failed"] = failed
            ci_summary["pending"] = pending
            if len(runs) == 0:
                ci_summary["status"] = "none"
            elif failed > 0:
                ci_summary["status"] = "failing"
            elif pending > 0:
                ci_summary["status"] = "pending"
            else:
                ci_summary["status"] = "passing"
        except Exception:
            pass

    return reviews_summary, ci_summary


def build_ai_diff_context(file_meta, max_chars=15500):
    priority = {"production": 0, "test": 1, "config_infra": 2, "docs": 3}
    ordered = sorted(file_meta["file_diffs"], key=lambda d: (priority.get(d["category"], 9), -(d["additions"] + d["deletions"])))
    chunks = []
    used = 0
    for d in ordered:
        header = f"\n=== FILE: {d['filename']} ({d['status']}, {d['category']}, {d['language']}, +{d['additions']}/-{d['deletions']}) ===\n"
        budget = max_chars - used - len(header)
        if budget < 200:
            break
        snippet = d["patch"][:budget]
        chunks.append(header + snippet)
        used += len(header) + len(snippet)
    return "".join(chunks)


def clamp_score(val, default=70):
    try:
        return max(0, min(100, int(round(float(val)))))
    except Exception:
        return default


def normalize_analysis(parsed, engine_name, fallback_ref):
    rubric_raw = parsed.get("rubric") or {}
    fb_rubric = fallback_ref["rubric"]
    rubric = {}
    for key in ("architecture", "code_quality", "testing", "security"):
        item = rubric_raw.get(key) or {}
        rubric[key] = {
            "score": clamp_score(item.get("score"), fb_rubric[key]["score"]),
            "rationale": str(item.get("rationale") or fb_rubric[key]["rationale"]).strip(),
        }

    skills = []
    for s in (parsed.get("verified_skills") or [])[:6]:
        if isinstance(s, dict):
            skills.append({
                "skill": str(s.get("skill", "")).strip(),
                "level": str(s.get("level", "Proficient")).strip(),
                "files": [str(x) for x in (s.get("files") or [])[:4]],
                "evidence": str(s.get("evidence", "")).strip(),
            })
        elif isinstance(s, str) and s.strip():
            skills.append({"skill": s.strip(), "level": "Proficient", "files": [], "evidence": "Demonstrated directly in PR diff."})

    evidence = []
    for ev in (parsed.get("reviewable_evidence") or [])[:5]:
        if isinstance(ev, dict):
            evidence.append({
                "file": str(ev.get("file", "PR Diff")).strip(),
                "observation": str(ev.get("observation", "")).strip(),
                "impact": str(ev.get("impact", "")).strip(),
            })
        elif isinstance(ev, str) and ev.strip():
            evidence.append({"file": "PR Diff", "observation": ev.strip(), "impact": "Verifiable in diff audit."})

    questions = []
    for q in (parsed.get("verification_questions") or [])[:3]:
        if isinstance(q, dict):
            questions.append({
                "question": str(q.get("question", "")).strip(),
                "expected_signal": str(q.get("expected_signal", "")).strip(),
            })

    overall = round(sum(rubric[k]["score"] for k in rubric) / 4)

    return {
        "overall_score": clamp_score(parsed.get("overall_score"), overall),
        "summary": str(parsed.get("summary") or fallback_ref["summary"]).strip(),
        "rubric": rubric,
        "verified_skills": skills or fallback_ref["verified_skills"],
        "reviewable_evidence": evidence or fallback_ref["reviewable_evidence"],
        "security_notes": [str(x).strip() for x in (parsed.get("security_notes") or fallback_ref["security_notes"]) if str(x).strip()][:4],
        "verification_questions": questions or fallback_ref["verification_questions"],
        "engine": engine_name,
    }


def deterministic_analysis(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci):
    counts = file_meta["category_counts"]
    langs = [l["language"] for l in file_meta["languages"]]
    findings = sec_scan["findings"]
    high_sec = [f for f in findings if f["severity"] == "HIGH"]

    arch_score = 72 + (8 if counts["production"] > 0 else 0) + (6 if counts["config_infra"] > 0 else 0) + (6 if pr_data.get("merged") else 0)
    quality_score = 70 + (8 if sec_scan["error_handling_files"] else 0) + (8 if hygiene["conventional_pct"] >= 50 else 0) + (6 if reviews["approvals"] > 0 else 0) - (4 if sec_scan["todo_count"] > 2 else 0)
    test_score = 52 + (24 if counts["test"] > 0 else 0) + (12 if sec_scan["test_assertion_files"] else 0) + (10 if ci["status"] == "passing" else 0)
    sec_score = 92 - (28 * len(high_sec)) - (8 * (len(findings) - len(high_sec)))

    arch_score = clamp_score(arch_score)
    quality_score = clamp_score(quality_score)
    test_score = clamp_score(test_score)
    sec_score = clamp_score(sec_score)

    rubric = {
        "architecture": {
            "score": arch_score,
            "rationale": f"Spans {counts['production']} production, {counts['test']} test, and {counts['config_infra']} config/infra file(s) with {file_meta['effective_lines_changed']} noise-adjusted lines changed.",
        },
        "code_quality": {
            "score": quality_score,
            "rationale": f"{hygiene['conventional_pct']}% conventional commit formatting; error handling observed in {len(sec_scan['error_handling_files'])} file(s); {reviews['approvals']} peer approval(s).",
        },
        "testing": {
            "score": test_score,
            "rationale": f"Test code represents {file_meta['test_ratio_pct']}% of effective code changes ({counts['test']} test file(s)); CI check status is '{ci['status']}'.",
        },
        "security": {
            "score": sec_score,
            "rationale": (
                f"Static diff scanner flagged {len(findings)} potential pattern(s) requiring manual inspection."
                if findings
                else "Zero high/medium security anti-patterns or hardcoded credentials detected across added lines."
            ),
        },
    }

    skills = []
    for lang_entry in file_meta["languages"][:3]:
        lang_name = lang_entry["language"]
        lang_files = [f["filename"] for f in file_meta["file_summaries"] if f["language"] == lang_name][:3]
        skills.append({
            "skill": f"{lang_name} Engineering",
            "level": "Advanced" if lang_entry["lines"] >= 150 else "Proficient",
            "files": lang_files,
            "evidence": f"Authored {lang_entry['lines']} modified lines ({lang_entry['pct']}% of effective diff) across {len(lang_files)} file(s).",
        })
    if counts["test"] > 0:
        skills.append({
            "skill": "Automated Testing & Verification",
            "level": "Proficient",
            "files": sec_scan["test_assertion_files"][:3] or [f["filename"] for f in file_meta["file_summaries"] if f["category"] == "test"][:3],
            "evidence": f"Updated {counts['test']} test file(s) accounting for {file_meta['test_ratio_pct']}% of code changes.",
        })
    if sec_scan["error_handling_files"]:
        skills.append({
            "skill": "Defensive Error Handling",
            "level": "Proficient",
            "files": sec_scan["error_handling_files"][:3],
            "evidence": "Implemented explicit exception/error handling paths in added code.",
        })

    top_files = [f["filename"] for f in file_meta["file_summaries"] if not f["ignored_noise"]][:3]
    evidence = [
        {
            "file": top_files[0] if top_files else "PR Diff",
            "observation": f"Modified {len(file_meta['file_summaries'])} file(s) ({file_meta['effective_lines_changed']} effective lines, {file_meta['noise_lines_excluded']} lockfile/generated lines excluded).",
            "impact": "Separates genuine engineering work from dependency/generated file churn.",
        },
        {
            "file": "Commit History",
            "observation": f"{len(contributors)} contributor(s) across {hygiene['non_merge_commits']} non-merge commit(s) ({hygiene['verified_commits']} cryptographically signed).",
            "impact": "Establishes individual commit-level authorship rather than team-level credit.",
        },
    ]
    if reviews["total_reviews"] > 0 or ci["total_checks"] > 0:
        evidence.append({
            "file": "Peer Review & CI",
            "observation": f"{reviews['approvals']} approval(s) from {len(reviews['reviewers'])} reviewer(s); CI checks: {ci['passed']}/{ci['total_checks']} passed.",
            "impact": "Confirms external engineering review and automated build verification.",
        })

    sec_notes = (
        [f"[{f['severity']}] {f['rule']} in {f['file']} (line ~{f['line']})" for f in findings[:4]]
        if findings
        else ["Static scan passed: no hardcoded credentials, eval/exec sinks, or insecure TLS flags detected in added lines."]
    )

    questions = [
        {
            "question": f"Walk through the design trade-offs made in {top_files[0] if top_files else 'this Pull Request'}—what edge cases did you handle?",
            "expected_signal": "Author should explain specific data flow, failure modes, and why alternative implementations were rejected.",
        },
        {
            "question": "How did you verify this change did not introduce regressions in existing behavior?",
            "expected_signal": "Author should reference concrete test cases, local validation steps, or CI checks tied to the modified files.",
        },
    ]

    overall = round((arch_score + quality_score + test_score + sec_score) / 4)
    return {
        "overall_score": overall,
        "summary": (
            f"Pull Request '{pr_data.get('title')}' modifies {len(file_meta['file_summaries'])} file(s) primarily in "
            f"{', '.join(langs[:3]) or 'source code'} with {file_meta['effective_lines_changed']} effective lines changed "
            f"across {len(contributors)} contributor(s)."
        ),
        "rubric": rubric,
        "verified_skills": skills,
        "reviewable_evidence": evidence,
        "security_notes": sec_notes,
        "verification_questions": questions,
        "engine": "Deterministic Static Analyzer",
    }


def parse_json_text(text):
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.I)
    match = re.search(r"\{.*\}", cleaned, re.S)
    return json.loads(match.group(0) if match else cleaned)


def call_gemini_endpoint(url, payload_bytes, headers):
    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=14) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        candidates = data.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
        return parse_json_text(text)


def analyze_with_ai(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci, fallback_ref):
    diff_context = build_ai_diff_context(file_meta)
    prompt = f"""You are a senior staff engineer conducting a rigorous, evidence-based Proof-of-Skill audit on a GitHub Pull Request.
Base EVERY claim strictly on the supplied diff and telemetry. Do not invent files, functions, or tests that do not appear in the input.

Return ONLY valid JSON matching this exact schema:
{{
  "overall_score": <integer 0-100>,
  "summary": "<2-3 sentence technical summary naming the exact subsystems/files changed and engineering purpose>",
  "rubric": {{
    "architecture": {{"score": <0-100>, "rationale": "<1-2 sentences citing specific files/patterns>"}},
    "code_quality": {{"score": <0-100>, "rationale": "<1-2 sentences on readability, error handling, modularity>"}},
    "testing": {{"score": <0-100>, "rationale": "<1-2 sentences referencing actual test files/CI status or lack thereof>"}},
    "security": {{"score": <0-100>, "rationale": "<1-2 sentences referencing static findings or input/auth hygiene>"}}
  }},
  "verified_skills": [
    {{"skill": "<concrete technical skill>", "level": "Foundational|Proficient|Advanced", "files": ["<exact filename>"], "evidence": "<1 specific sentence citing code/symbol from diff>"}}
  ],
  "reviewable_evidence": [
    {{"file": "<exact filename>", "observation": "<concrete code change or engineering decision visible in the diff>", "impact": "<why this proves real engineering competence>"}}
  ],
  "security_notes": ["<1 to 3 concrete security/hygiene observations referencing exact files or static scan results>"],
  "verification_questions": [
    {{"question": "<specific technical question an interviewer can ask the author about a concrete function/change in this diff>", "expected_signal": "<what a genuine author who wrote this code would explain>"}}
  ]
}}

Provide 4-6 verified_skills, 4-5 reviewable_evidence items, and 3 verification_questions.

PR Metadata:
- Repo: {pr_data.get('base', {}).get('repo', {}).get('full_name')}
- Title: {pr_data.get('title')}
- Body: {(pr_data.get('body') or '')[:800]}
- State: {'MERGED' if pr_data.get('merged') else pr_data.get('state')}
- Languages: {json.dumps(file_meta['languages'])}
- File Categories: {json.dumps(file_meta['category_counts'])}
- Test Ratio: {file_meta['test_ratio_pct']}%
- Contributors: {json.dumps(contributors)}
- Commit Hygiene: {json.dumps(hygiene)}
- Peer Reviews: {json.dumps(reviews)}
- CI Checks: {json.dumps(ci)}
- Static Security Findings: {json.dumps(sec_scan['findings'])}

Filtered Code Diffs:
{diff_context}
"""

    # Tier 1: Amazon Bedrock (Converse API works cleanly across Claude/Nova/Llama)
    try:
        resp = bedrock.converse(
            modelId=BEDROCK_MODEL_ID,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 2000, "temperature": 0.15},
        )
        content_blocks = resp.get("output", {}).get("message", {}).get("content") or []
        text = "".join(b.get("text", "") for b in content_blocks).strip()
        parsed = parse_json_text(text)
        return normalize_analysis(parsed, f"Amazon Bedrock ({BEDROCK_MODEL_ID})", fallback_ref)
    except Exception as bedrock_err:
        print(f"[git-cred] Bedrock failed, falling back to Gemini: {bedrock_err}")

    # Tier 2: Google Gemini Fallback
    if GEMINI_API_KEY:
        try:
            payload = json.dumps({
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": 0.15,
                    "maxOutputTokens": 4096,
                    "responseMimeType": "application/json",
                },
            }).encode("utf-8")

            studio_url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
            try:
                parsed = call_gemini_endpoint(
                    studio_url,
                    payload,
                    {"Content-Type": "application/json", "x-goog-api-key": GEMINI_API_KEY},
                )
                return normalize_analysis(parsed, f"Google Gemini ({GEMINI_MODEL})", fallback_ref)
            except urllib.error.HTTPError as he:
                if he.code not in (401, 403):
                    raise

            vertex_url = (
                f"https://aiplatform.googleapis.com/v1beta1/publishers/google/models/"
                f"{GEMINI_MODEL}:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
            )
            parsed = call_gemini_endpoint(vertex_url, payload, {"Content-Type": "application/json"})
            return normalize_analysis(parsed, f"Google Gemini ({GEMINI_MODEL})", fallback_ref)
        except Exception as gemini_err:
            print(f"[git-cred] Gemini failed, falling back to Static Analyzer: {gemini_err}")

    # Tier 3: Deterministic Static Analyzer
    return fallback_ref


def lambda_handler(event, context):
    method = (
        event.get("requestContext", {}).get("http", {}).get("method")
        or event.get("httpMethod")
        or "GET"
    ).upper()

    if method == "OPTIONS":
        return response(200, {"ok": True})

    query_params = event.get("queryStringParameters") or {}

    if method == "GET":
        auth_id = (query_params.get("id") or "").strip()
        if not auth_id:
            return response(200, {
                "status": "git-cred API v2 live",
                "table": TABLE_NAME,
                "engines": ["Amazon Bedrock", f"Google Gemini ({GEMINI_MODEL})", "Static Analyzer"],
            })
        try:
            res = table.get_item(Key={"auth-id": auth_id})
            item = res.get("Item")
            if not item:
                return response(404, {"error": f"No credential found for ID '{auth_id}'."})
            return response(200, {"credential": item})
        except Exception as e:
            return response(500, {"error": f"Database lookup failed: {str(e)}"})

    if method == "POST":
        try:
            body = json.loads(event.get("body") or "{}")
        except json.JSONDecodeError:
            return response(400, {"error": "Invalid JSON request body."})

        action = (body.get("action") or "analyze").strip().lower()

        # Action: Live Cryptographic Re-Verification against GitHub
        if action == "verify":
            auth_id = (body.get("auth_id") or "").strip()
            if not auth_id:
                return response(400, {"error": "auth_id is required for live verification."})
            try:
                res = table.get_item(Key={"auth-id": auth_id})
                item = res.get("Item")
                if not item:
                    return response(404, {"error": f"Credential '{auth_id}' not found."})

                owner, repo, pr_number = parse_pr_url(item["pr_url"])
                live_pr = github_request(f"/repos/{owner}/{repo}/pulls/{pr_number}")
                live_diff = github_request(
                    f"/repos/{owner}/{repo}/pulls/{pr_number}",
                    accept="application/vnd.github.v3.diff",
                )
                live_hash = hashlib.sha256(live_diff.encode("utf-8")).hexdigest()
                stored_hash = item.get("diff_sha256", "")
                matched = live_hash == stored_hash
                return response(200, {
                    "verification": {
                        "auth_id": auth_id,
                        "intact": matched,
                        "stored_sha256": stored_hash,
                        "live_sha256": live_hash,
                        "live_pr_state": "MERGED" if live_pr.get("merged") else (live_pr.get("state") or "").upper(),
                        "checked_at": datetime.now(timezone.utc).isoformat(),
                    }
                })
            except Exception as e:
                return response(500, {"error": f"Live verification failed: {str(e)}"})

        # Action: Mentor / Faculty / Lead Cryptographic Sign-Off
        if action == "signoff":
            auth_id = (body.get("auth_id") or "").strip()
            mentor_name = (body.get("mentor_name") or "").strip()
            mentor_role = (body.get("mentor_role") or "Technical Mentor").strip()
            notes = (body.get("notes") or "").strip()[:300]
            if not auth_id or not mentor_name:
                return response(400, {"error": "auth_id and mentor_name are required."})

            try:
                existing = table.get_item(Key={"auth-id": auth_id}).get("Item")
                if not existing:
                    return response(404, {"error": f"Credential '{auth_id}' not found."})

                signed_at = datetime.now(timezone.utc).isoformat()
                attestation_payload = f"{auth_id}:{existing.get('diff_sha256', '')}:{mentor_name}:{mentor_role}:{signed_at}"
                attestation_hash = hashlib.sha256(attestation_payload.encode("utf-8")).hexdigest()[:24]

                signoff_obj = {
                    "verified": True,
                    "mentor_name": mentor_name,
                    "mentor_role": mentor_role,
                    "notes": notes,
                    "signed_at": signed_at,
                    "attestation_hash": attestation_hash,
                }
                updated = table.update_item(
                    Key={"auth-id": auth_id},
                    UpdateExpression="SET mentor_signoff = :s, mentor_signoffs = list_append(if_not_exists(mentor_signoffs, :empty), :entry)",
                    ExpressionAttributeValues=to_dynamodb({
                        ":s": signoff_obj,
                        ":empty": [],
                        ":entry": [signoff_obj],
                    }),
                    ReturnValues="ALL_NEW",
                )
                return response(200, {"credential": updated["Attributes"]})
            except Exception as e:
                return response(500, {"error": f"Sign-off failed: {str(e)}"})

        # Action: Full Pull Request Proof Generation
        pr_url = (body.get("pr_url") or "").strip()
        if not pr_url:
            return response(400, {"error": "Please provide a public GitHub Pull Request URL."})

        try:
            owner, repo, pr_number = parse_pr_url(pr_url)

            # Fetch core PR endpoints concurrently
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                f_pr = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}")
                f_diff = pool.submit(
                    github_request,
                    f"/repos/{owner}/{repo}/pulls/{pr_number}",
                    "application/vnd.github.v3.diff",
                )
                f_files = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}/files?per_page=100")
                f_commits = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}/commits?per_page=100")

                pr_data = f_pr.result()
                diff_text = f_diff.result()
                pr_files = f_files.result()
                commits = f_commits.result()

            pr_author = (pr_data.get("user") or {}).get("login", "unknown")
            head_sha = (pr_data.get("head") or {}).get("sha", "")
            base_branch = (pr_data.get("base") or {}).get("ref", "")
            head_branch = (pr_data.get("head") or {}).get("ref", "")

            # Run file analysis, security scan, contributor extraction, and reviews/CI in parallel
            file_meta = analyze_files_metadata(pr_files)
            sec_scan = scan_security_and_hygiene(pr_files)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_contrib = pool.submit(extract_contributors, owner, repo, pr_number, pr_author, commits, pr_files)
                f_signals = pool.submit(extract_review_and_ci_signals, owner, repo, pr_number, head_sha)
                contributors, hygiene, commit_log = f_contrib.result()
                reviews, ci = f_signals.result()

            fallback_ref = deterministic_analysis(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci)
            analysis = analyze_with_ai(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci, fallback_ref)

            diff_hash = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
            auth_id = f"GC-{uuid.uuid4().hex[:8].upper()}"
            created_at = datetime.now(timezone.utc).isoformat()
            seal_input = f"{auth_id}|{owner}/{repo}#{pr_number}|{head_sha}|{diff_hash}|{created_at}"
            record_seal = hashlib.sha256(seal_input.encode("utf-8")).hexdigest()

            record = {
                "auth-id": auth_id,
                "schema_version": "2.0",
                "pr_url": f"https://github.com/{owner}/{repo}/pull/{pr_number}",
                "repo": f"{owner}/{repo}",
                "pr_number": pr_number,
                "pr_title": pr_data.get("title", ""),
                "pr_author": pr_author,
                "pr_state": pr_data.get("state", ""),
                "merged": bool(pr_data.get("merged", False)),
                "merged_at": pr_data.get("merged_at") or "",
                "base_branch": base_branch,
                "head_branch": head_branch,
                "head_sha": head_sha,
                "additions": int(pr_data.get("additions", 0)),
                "deletions": int(pr_data.get("deletions", 0)),
                "changed_files": int(pr_data.get("changed_files", 0)),
                "diff_sha256": diff_hash,
                "record_seal": record_seal,
                "file_metrics": {
                    "category_counts": file_meta["category_counts"],
                    "category_lines": file_meta["category_lines"],
                    "languages": file_meta["languages"],
                    "test_ratio_pct": file_meta["test_ratio_pct"],
                    "effective_lines_changed": file_meta["effective_lines_changed"],
                    "noise_lines_excluded": file_meta["noise_lines_excluded"],
                },
                "file_diffs": file_meta["file_diffs"],
                "security_scan": sec_scan,
                "contributors": contributors,
                "commit_hygiene": hygiene,
                "commit_log": commit_log,
                "peer_reviews": reviews,
                "ci_checks": ci,
                "analysis": analysis,
                "mentor_signoff": {"verified": False},
                "mentor_signoffs": [],
                "created_at": created_at,
            }

            table.put_item(Item=to_dynamodb(record))
            return response(200, {"credential": record})

        except ValueError as ve:
            return response(400, {"error": str(ve)})
        except urllib.error.HTTPError as he:
            return response(
                he.code,
                {"error": f"GitHub API error ({he.code}): Verify the PR URL exists and the repository is public."},
            )
        except Exception as e:
            return response(500, {"error": f"Analysis failed: {str(e)}"})

    return response(405, {"error": "Method not allowed."})