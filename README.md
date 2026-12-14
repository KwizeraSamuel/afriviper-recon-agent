# Afriviper Recon Portal

Passive external security reviews, a public score check, consultant-led service requests and an admin workspace.

## Upload to GitHub
`app.py`, `security_hardening.py`, `storage.py`, `requirements.txt` (all four are needed to run).
Optional: `test_portal.py`, `test_security_hardening.py`, `requirements-dev.txt`, this file.
Use a separate branch first, and point a second Streamlit app at it to try it before merging.

## Streamlit Secrets
Keep your existing values and add the ones below. Plain settings must come **above** any `[admins.*]` section.

```toml
NEBIUS_API_KEY = "..."
TAVILY_API_KEY = "..."
DOMAIN_VERIFICATION_SECRET = "at least 32 random characters"
DATABASE_URL = "postgresql://USER:PASSWORD@HOST:5432/DBNAME?sslmode=require"
# LEAD_WEBHOOK_URL = "https://..."
# NEBIUS_API_BASE = "..."   NEBIUS_MODEL = "..."   # only to change the defaults

[admins.samuel]
password_hash = "pbkdf2_sha256$..."
role = "owner"
```

Never commit this file or any key to GitHub.

### First sign-in
1. Deploy with your current `PORTAL_PIN` still set, and sign in with it.
2. Open **Team and activity**, create your account, and paste the lines it gives into Secrets.
   The same tab offers a `DOMAIN_VERIFICATION_SECRET` if none is set.
3. Sign in with your username, then delete `PORTAL_PIN`. Once any account exists the PIN is ignored.

### Database
Create a free PostgreSQL database (Neon or Supabase) and copy its connection string.
On Supabase use the **pooler** connection string. Tables are created automatically, with row level
security switched on. Without `DATABASE_URL`, requests and leads are lost at every restart.

## Roles
| | analyst | owner |
|---|---|---|
| Run reviews, outreach drafts, view and update requests, view leads | yes | yes |
| Export, delete requests, activity log, create account lines | no | yes |

## Protections in this version
- Scanner connects only to addresses just validated as public, including after redirects.
- PBKDF2 passwords, 5 attempts per account per 5 minutes, 30 minute idle and 8 hour maximum session.
- Shared rate limits for public scans and forms. Webhook must be HTTPS to a public host.
- AI text with unexpected links, accusations or a wrong score is replaced by the standard text.
- Submitting a service request never starts a scan or test.

## Still not covered
- No multi-factor sign-in. Protect the GitHub and Streamlit accounts with it.
- Public rate limits are per browser session plus an overall cap, so one abuser can use up the hourly cap.
- The AI text filter is not a fact check. Read every report before sending it.
- Decide how long you keep visitor details, publish a privacy notice, and check whether you need to
  register with Uganda's Personal Data Protection Office.

## Tests
```bash
pip install -r requirements-dev.txt
pytest -q          # set TEST_DATABASE_URL to include PostgreSQL (the test tables are emptied)
```
