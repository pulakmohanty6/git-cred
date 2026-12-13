```markdown
# git-cred — Cryptographic Proof of Engineering Skill

**git-cred** transforms public GitHub Pull Requests into tamper-evident, auditable Proof-of-Skill credentials. Instead of relying on self-reported resumes or team-level repository links, **git-cred** extracts individual commit-level authorship, filters out lockfile and generated-code churn, runs static security and hygiene checks, generates file-anchored technical audits, and seals every credential in Amazon DynamoDB with SHA-256 diff fingerprints.

---

## Live Deployment (`ap-south-1`)

* **Web Application (Amazon S3):** `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com`
* **Serverless API (AWS Lambda Function URL):** `https://uhnuaxa2doqfcn62b4aookph2y0sgriq.lambda-url.ap-south-1.on.aws/`
* **Source Repository:** `https://github.com/pulakmohanty6/git-cred`

---

## Architecture

```text
┌───────────────────────────┐       HTTPS (JSON)       ┌──────────────────────────────────────────────┐
│   Frontend SPA (S3)       │ ───────────────────────► │   AWS Lambda: git-cred-api (Python 3.13)     │
│   git-cred-ui-anshup      │ ◄─────────────────────── │   • Concurrent GitHub REST & Diff Ingestion  │
└───────────────────────────┘                          │   • Noise-Filtered Commit Attribution        │
                                                       │   • Line-Level Static Security Scanner       │
                                                       │   • SHA-256 Fingerprinting & Record Sealing  │
                                                       └──────────┬─────────────────────────┬─────────┘
                                                                  │                         │
                                                                  ▼                         ▼
                                                  ┌───────────────────────────┐   ┌───────────────────┐
                                                  │   3-Tier AI Audit Chain   │   │  Amazon DynamoDB  │
                                                  │  1. Amazon Bedrock        │   │  Table: git-cred  │
                                                  │     (Claude 3 Haiku)      │   │  PK: auth-id      │
                                                  │  2. Google Gemini 2.5     │   └───────────────────┘
                                                  │  3. Deterministic Static  │
                                                  └───────────────────────────┘

```

### AWS Stack

* **Compute:** AWS Lambda (`git-cred-api`, Python 3.13, zero external dependencies—built purely on Python standard library and `boto3`).
* **Database:** Amazon DynamoDB (`git-cred`, On-Demand capacity, partition key `auth-id`).
* **AI Evaluation:** Amazon Bedrock (`anthropic.claude-3-haiku-20240307-v1:0` via the Converse API) with automatic fallback to Google Gemini (`gemini-2.5-flash`) and a built-in deterministic static analyzer for 100% uptime.
* **Frontend Hosting:** Amazon S3 (`git-cred-ui-anshup`, static website hosting, single-file zero-build SPA).

---

## Core Capabilities

1. **Noise-Filtered Commit Attribution:** Excludes merge commits and lockfiles/generated artifacts (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `*.min.js`, `dist/`, `build/`) when computing individual ownership percentages, test-line contributions, and GPG/SSH signature counts.
2. **Cryptographic Fingerprinting & Live Tamper Check:** Computes a `diff_sha256` hash over the raw unified PR diff and seals the record (`auth-id|repo#pr|head_sha|diff_sha256|created_at`). Recruiters can click **Re-Verify vs GitHub** at any time to verify the live GitHub PR diff has not been altered since credential issuance.
3. **Line-Level Static Security & Hygiene Scan:** Inspects added lines across non-generated files for hardcoded API keys/secrets, dynamic code execution (`eval`/`exec`), shell injection (`subprocess(..., shell=True)`), DOM XSS sinks (`innerHTML`), disabled TLS verification, and unsafe YAML loaders, while tracking structured exception handling and test assertions.
4. **4-Dimension Engineering Rubric:** Evaluates **Architecture & Scope**, **Code Quality & Hygiene**, **Testing & Verification**, and **Security & Edge Cases** (0–100) with file-specific rationales and a file-anchored skills matrix.
5. **Interviewer Authorship Verification Prompts:** Generates targeted technical questions and expected author signals derived directly from the diff so an interviewer or mentor can verify genuine authorship in under two minutes.
6. **Mentor / Faculty Cryptographic Sign-Offs:** Allows technical leads or faculty advisors to inspect the diff and append a signed attestation (`attestation_hash`) bound to the PR's SHA-256 fingerprint.

---

## Repository Structure

```text
git-cred/
├── backend/
│   └── lambda_function.py        # AWS Lambda handler, GitHub ingestion, security scanner, 3-tier AI chain
├── frontend/
│   └── index.html                # Single-page application UI with per-file diff viewer & print/JSON export
├── infra/
│   └── s3-bucket-policy.json     # Public read bucket policy for S3 static website hosting
├── .gitignore
└── README.md

```

---

## API Reference

| Method | Endpoint / Action | Payload / Query | Description |
| --- | --- | --- | --- |
| `GET` | `/` | — | Health check returning active table and AI engine chain |
| `GET` | `/?id=GC-XXXXXXXX` | Query param `id` | Retrieves a sealed Proof-of-Skill record from DynamoDB |
| `POST` | `action: "analyze"` | `{"action": "analyze", "pr_url": "..."}` | Audits a public GitHub PR, scores it, and stores the credential |
| `POST` | `action: "verify"` | `{"action": "verify", "auth_id": "GC-..."}` | Re-fetches the live GitHub PR diff and compares its SHA-256 hash |
| `POST` | `action: "signoff"` | `{"action": "signoff", "auth_id": "GC-...", "mentor_name": "...", "mentor_role": "...", "notes": "..."}` | Appends a cryptographically sealed mentor attestation |

---

## Deployment & Configuration

### 1. DynamoDB

Create a table named **`git-cred`** in `ap-south-1` with partition key **`auth-id`** (`String`).

### 2. AWS Lambda (`git-cred-api`)

1. Create a **Python 3.13** function (`git-cred-api`) with a **Function URL** enabled (`Auth type: NONE`, CORS enabled for `GET`, `POST`, `OPTIONS`).
2. Attach **`AmazonDynamoDBFullAccess`** and **`AmazonBedrockFullAccess`** to the function's IAM execution role and set Timeout to **1 minute**.
3. Deploy `backend/lambda_function.py` at the function root as `lambda_function.py`.
4. Configure Environment Variables:
* `TABLE_NAME` = `git-cred`
* `BEDROCK_MODEL_ID` = `anthropic.claude-3-haiku-20240307-v1:0`
* `GEMINI_API_KEY` = *(optional fallback key)*
* `GEMINI_MODEL` = `gemini-2.5-flash`
* `GITHUB_TOKEN` = *(optional GitHub PAT to raise rate limits from 60 to 5,000 req/hr)*



### 3. Amazon S3 (`git-cred-ui-anshup`)

1. Create bucket **`git-cred-ui-anshup`**, disable *Block all public access*, and apply `infra/s3-bucket-policy.json`.
2. Enable **Static website hosting** with `index.html` as both the Index and Error document.
3. Upload `frontend/index.html` directly to the bucket root.

---

## Quick Demo Walkthrough

1. Open `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com`.
2. Select **`aws/aws-cdk#36538`** (or paste any public GitHub PR URL) and click **Analyze & Issue Proof**.
3. Inspect the **Engineering Rubric**, **Verified Technical Skills**, **Commit-Level Contributor Attribution**, **Interviewer Verification Prompts**, and **Interactive Diff Audit Inspector**.
4. Click **Re-Verify vs GitHub** to confirm the live SHA-256 diff match, add a **Mentor Sign-Off**, and open the **Copy Share Link** URL in an incognito window to verify DynamoDB persistence.

---

## Contributors

* **Anshup** ([@AnshuPx17](https://www.google.com/search?q=https://github.com/AnshuPx17))
* **Pulak Mohanty** ([@pulakmohanty6](https://www.google.com/search?q=https://github.com/pulakmohanty6))
* **Aaruni Sahay** ([@aarunisahay20](https://www.google.com/search?q=https://github.com/aarunisahay20))
