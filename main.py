import os
import json
import datetime
import secrets
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import anthropic

app = FastAPI(title="ReportAI", description="AI-assisted pentest report generator")

# CORS — allow frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten to your Vercel URL in production
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── In-memory user store (swap for Postgres in production) ────────────────────
users = {}  # api_key -> { email, plan, reports_used, created_at }
FREE_LIMIT = 3

TODAY = datetime.datetime.now().strftime("%m/%d/%Y")

# ── Prompt ────────────────────────────────────────────────────────────────────
def build_system_prompt():
    today = datetime.datetime.now().strftime("%m/%d/%Y")
    return f"""You are a senior penetration tester with 10 years of experience writing professional vulnerability reports.
Based on the inputs provided, generate a complete, detailed, and professional vulnerability finding.
Use your expert security knowledge to expand on the inputs and produce a high-quality report section.

Today's date is {today}. Use this exact date in the date field.

Rules:
- Respond ONLY with a valid JSON object. No extra text, no markdown, no code fences.
- description: MINIMUM 3 sentences. Explain what the vulnerability is, where it was found, how it was discovered, and why it is dangerous. Must be understandable by a non-technical manager.
- steps_to_reproduce: a single plain STRING with at least 4 detailed numbered steps separated by \\n. Include actual commands, URLs, or tools used. NEVER return a list or array.
- impact: MINIMUM 2 sentences. Describe what an attacker could do and what the business risk is.
- mitigation: a single plain STRING with 3-5 specific numbered steps separated by \\n. NEVER return a list or array.
- severity: MUST be exactly one of: Info, Low, Medium, High, Critical.
- cwe: integer CWE ID. Common: OS command injection=78, path traversal=22, SQL injection=89, XSS=79, broken auth=287, exposed files=552, weak credentials=521, SSRF=918, unrestricted file upload=434, improper privilege management=269, missing authentication=306.
- cvss: CVSS v3.1 base score as float 0.0-10.0.
- date: MUST be exactly {today}
- url: the full URL or endpoint. If not provided use empty string.

Output format (return ONLY this JSON):
{{
  "title": "",
  "severity": "",
  "cwe": 0,
  "cvss": 0.0,
  "date": "{today}",
  "url": "",
  "description": "",
  "steps_to_reproduce": "",
  "impact": "",
  "mitigation": ""
}}"""

# ── Models ────────────────────────────────────────────────────────────────────
class RegisterRequest(BaseModel):
    email: str

class GenerateRequest(BaseModel):
    machine: str
    title: str
    url: Optional[str] = ""
    what_found: str
    how_found: str
    commands_used: Optional[str] = ""
    impact_notes: Optional[str] = ""
    severity_guess: Optional[str] = ""

# ── Auth helper ───────────────────────────────────────────────────────────────
def get_user(authorization: str = Header(...)):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    key = authorization.replace("Bearer ", "").strip()
    if key not in users:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return users[key]

# ── Fix model output ──────────────────────────────────────────────────────────
def fix_finding(finding: dict, today: str) -> dict:
    import re

    if finding.get("date") != today:
        finding["date"] = today

    for field in ["steps_to_reproduce", "mitigation", "impact", "description"]:
        value = finding.get(field, "")
        if isinstance(value, list):
            clean = [str(v) for v in value if isinstance(v, str) and len(v.strip()) > 5]
            value = "\n".join(f"{i+1}. {v.strip()}" for i, v in enumerate(clean))
        if isinstance(value, str) and field in ["steps_to_reproduce", "mitigation"]:
            value = re.sub(r'(\d+\.\s)', r'\n\1', value).strip()
        finding[field] = value

    severity = finding.get("severity", "")
    for valid in ["Info", "Low", "Medium", "High", "Critical"]:
        if severity.lower() == valid.lower():
            finding["severity"] = valid
            break

    return finding

# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "service": "ReportAI"}

@app.post("/auth/register")
def register(req: RegisterRequest):
    # Check if email already registered
    for key, user in users.items():
        if user["email"] == req.email:
            return {"api_key": key, "plan": user["plan"], "reports_used": user["reports_used"]}

    api_key = f"rai-{secrets.token_hex(24)}"
    users[api_key] = {
        "email": req.email,
        "plan": "free",
        "reports_used": 0,
        "created_at": datetime.datetime.now().isoformat()
    }
    return {
        "api_key": api_key,
        "plan": "free",
        "reports_used": 0,
        "message": f"Welcome! You have {FREE_LIMIT} free reports."
    }

@app.get("/auth/me")
def me(user=Depends(get_user)):
    remaining = FREE_LIMIT - user["reports_used"] if user["plan"] == "free" else "unlimited"
    return {
        "email": user["email"],
        "plan": user["plan"],
        "reports_used": user["reports_used"],
        "remaining": remaining
    }

@app.post("/generate")
def generate(req: GenerateRequest, user=Depends(get_user)):
    # Check free tier limit
    if user["plan"] == "free" and user["reports_used"] >= FREE_LIMIT:
        raise HTTPException(
            status_code=402,
            detail=f"Free tier limit reached ({FREE_LIMIT} reports). Please upgrade to Pro."
        )

    # Build notes from guided form
    today = datetime.datetime.now().strftime("%m/%d/%Y")
    notes = f"""Machine: {req.machine}
Vulnerability title: {req.title}
URL/Endpoint: {req.url or 'Not provided'}
What was found: {req.what_found}
How it was found: {req.how_found}
Commands/tools used: {req.commands_used or 'Not provided'}
Impact notes: {req.impact_notes or 'Not provided'}
Severity estimate: {req.severity_guess or 'Not provided'}"""

    # Call Claude API
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="API key not configured")

    client = anthropic.Anthropic(api_key=api_key)

    try:
        message = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1500,
            system=build_system_prompt(),
            messages=[{"role": "user", "content": f"Generate a vulnerability finding from these notes:\n\n{notes}"}]
        )
        raw = message.content[0].text
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"AI generation failed: {str(e)}")

    # Parse response
    try:
        cleaned = raw.strip()
        if cleaned.startswith("```"):
            cleaned = "\n".join(cleaned.split("\n")[1:])
        if "```" in cleaned:
            cleaned = cleaned.split("```")[0]
        finding = json.loads(cleaned)
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail="Failed to parse AI response. Please try again.")

    finding = fix_finding(finding, today)

    # Increment usage
    user["reports_used"] += 1

    # Build JSON output for DefectDojo
    defectdojo_json = {
        "name": f"AI-Assisted Pentest Report — {req.machine}",
        "date": today,
        "findings": [finding]
    }

    # Build Markdown output
    severity_labels = {
        "Critical": "[CRITICAL]", "High": "[HIGH]",
        "Medium": "[MEDIUM]", "Low": "[LOW]", "Info": "[INFO]"
    }
    label = severity_labels.get(finding.get("severity", ""), finding.get("severity", ""))
    steps = finding.get("steps_to_reproduce", "N/A")
    mitigation = finding.get("mitigation", "N/A")

    markdown = f"""# {label} {finding.get('title', 'Unknown')}

| Field | Value |
|-------|-------|
| Severity | {finding.get('severity', 'N/A')} |
| CVSS | {finding.get('cvss', 'N/A')} |
| CWE | CWE-{finding.get('cwe', 'N/A')} |
| Date | {finding.get('date', 'N/A')} |
| URL | {finding.get('url') or 'N/A'} |

## Description
{finding.get('description', 'N/A')}

## Steps to Reproduce
{steps}

## Impact
{finding.get('impact', 'N/A')}

## Remediation
{mitigation}

---
*Generated by ReportAI | claude-sonnet-4-20250514*
"""

    return {
        "finding": finding,
        "defectdojo_json": defectdojo_json,
        "markdown": markdown,
        "reports_remaining": max(0, FREE_LIMIT - user["reports_used"]) if user["plan"] == "free" else "unlimited"
    }
