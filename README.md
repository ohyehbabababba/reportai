# ReportAI

AI-powered pentest report generator. Fill in guided fields → get a complete structured finding → download JSON for DefectDojo.

## Stack
- **Backend**: FastAPI (Python) — deploy to Railway
- **Frontend**: Plain HTML/CSS/JS — deploy to Vercel
- **AI**: Claude API (Anthropic)

---

## Local development

### Backend
```bash
cd backend
pip install -r requirements.txt
cp .env.example .env
# Add your Anthropic API key to .env
uvicorn main:app --reload --port 8000
```

### Frontend
Open `frontend/index.html` in your browser.
Make sure the `API` variable at the bottom of index.html points to `http://localhost:8000`.

---

## Deploy to production

### Backend → Railway
1. Push to GitHub
2. Connect repo to Railway (railway.app)
3. Set environment variable: `ANTHROPIC_API_KEY=your_key`
4. Railway auto-deploys — copy the Railway URL

### Frontend → Vercel
1. Connect frontend folder to Vercel (vercel.com)
2. Update the `API` variable in index.html to your Railway URL
3. Deploy

---

## API endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/auth/register` | None | Register email, get API key |
| GET | `/auth/me` | Bearer key | Get usage info |
| POST | `/generate` | Bearer key | Generate finding |
| GET | `/health` | None | Health check |

---

## Free tier
- 3 reports free per account
- Enforced server-side
- Swap in-memory store for Postgres for production
