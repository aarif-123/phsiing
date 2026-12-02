# 🚀 PhishGuard AI - Deployment Guide

Deploy on **Vercel** (frontend + serverless backend) with **Supabase** (auth + database).

---

## 📋 Prerequisites

- [GitHub](https://github.com) account
- [Vercel](https://vercel.com) account
- [Supabase](https://supabase.com) account (free tier)
- [Python 3.11+](https://python.org) (for local development)

---

## 🗄️ Step 1: Set Up Supabase

1. Create a new project at [supabase.com](https://supabase.com)
2. Go to **SQL Editor** and run the migrations:
   - `backend/supabase_pairing_migration.sql`
   - `backend/supabase_scans_migration.sql`
3. Go to **Settings → API** and copy:
   - `SUPABASE_URL`
   - `SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY`
4. Go to **Settings → Auth → JWT Secret** and copy `SUPABASE_JWT_SECRET`
5. Go to **Settings → Database** and copy `DATABASE_URL`

---

## 🌐 Step 2: Deploy on Vercel

### Option A: Connect GitHub to Vercel (Recommended)

1. Push this repository to GitHub
2. Log in to [Vercel](https://vercel.com)
3. Click **"Add New Project"**
4. Import your `agentiSirProject` repository
5. Configure:
   - **Framework Preset:** Other
   - **Root Directory:** `./` (project root)
   - **Build Command:** `echo "skip"`
   - **Output Directory:** `frontend/user-portal`
   - **Install Command:** `echo "skip"`
6. Click **"Deploy"**

### Option B: Vercel CLI

```bash
npm install -g vercel
vercel login
vercel
```
---

## 🔐 Step 3: Configure Vercel Environment Variables

In your Vercel project dashboard, go to **Settings → Environment Variables** and add:

| Variable | Value | Source |
|----------|-------|--------|
| `SUPABASE_URL` | `https://your-project-ref.supabase.co` | Supabase → Settings → API |
| `SUPABASE_ANON_KEY` | `your-anon-key` | Supabase → Settings → API |
| `SUPABASE_SERVICE_ROLE_KEY` | `your-service-role-key` | Supabase → Settings → API |
| `SUPABASE_JWT_SECRET` | `your-jwt-secret` | Supabase → Settings → Auth → JWT Secret |
| `DATABASE_URL` | `postgres://...` | Supabase → Settings → Database |
| `API_BASE_URL` | `https://your-app.vercel.app` | Your Vercel domain |
| `ENABLE_L1_CACHE` | `true` | Optional |

Click **Redeploy** after adding variables.

---

## 📱 Step 4: Load Chrome Extension

The extension is client-side and loads unpacked:

1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** → select `extension/` folder
4. Extension icon appears in toolbar

**Pairing:**
1. Open the user portal on your Vercel domain
2. Sign in → Preferences → Generate Pairing Code
3. Open extension popup → Enter code → Click Pair

---

## 🏗️ Architecture on Vercel

```
┌─────────────────────────────────────────────────────────┐
│                    Vercel Platform                      │
│  ┌─────────────────┐  ┌─────────────────────────────┐  │
│  │  Frontend       │  │  Serverless Functions       │  │
│  │  (Static HTML)  │  │  (FastAPI via Vercel Python)│  │
│  │  /api/v1/*      │  │  /api/v1/scan/url           │  │
│  │                 │  │  /api/v1/scan/email         │  │
│  │  → user-portal/ │  │  /api/v1/user/scans         │  │
│  │  → admin/       │  │  /api/v1/extension/*        │  │
│  └─────────────────┘  └─────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │   Supabase      │
                    │  (Auth + DB)    │
                    └─────────────────┘
```

---

## ⚠️ Known Limitations on Vercel Serverless

| Feature | Status | Notes |
|---------|--------|-------|
| URL scanning | ✅ | Works via serverless function |
| Email scanning | ✅ | Works via serverless function |
| Playwright sandbox | ❌ | Not available on Vercel serverless (no browser) |
| GraphSAGE recon | ⚠️ | May timeout on free tier (10s limit) |
| LangGraph agent | ⚠️ | May timeout on free tier |
| WebSocket | ❌ | Not supported on Vercel |

**For full feature set:** Deploy backend separately on [Railway](https://railway.app), [Render](https://render.com), or [Fly.io](https://fly.io), and point `API_BASE_URL` to that domain.

---

## 🧪 Step 6: Verify Deployment

1. Visit your Vercel URL: `https://your-app.vercel.app`
2. Sign in with Supabase Auth
3. Generate pairing code in Preferences
4. Load extension and pair
5. Visit `http://example.com` — extension should scan and block if phishing
6. Check dashboard — metrics should populate

---

## 🛠️ Troubleshooting

| Issue | Solution |
|-------|----------|
| CORS errors | Add your Vercel domain to `allow_origins` in `backend/app/main.py` |
| 401 Unauthorized | Check `SUPABASE_JWT_SECRET` is set correctly in Vercel |
| 422 Unprocessable Entity | Extension sends non-HTTP(S) URL — this is now skipped gracefully |
| Function timeout | Upgrade Vercel plan or deploy backend separately |
| Extension not pairing | Check `API_BASE_URL` points to your Vercel domain |

---

## 📁 Repository Structure (for GitHub)

```
agentiSirProject/
├── .github/
├── .gitignore              # Excludes .env, __pycache__, .venv, etc.
├── .env.example            # Template (NOT .env)
├── vercel.json             # Vercel deployment config
├── DEPLOYMENT.md           # This file
├── README.md               # Project documentation
├── requirements.txt        # Python dependencies
├── api/
│   ├── __init__.py         # Vercel serverless entry point
│   └── index.py            # FastAPI app wrapper
├── backend/
│   ├── app/
│   │   ├── main.py         # FastAPI gateway
│   │   ├── auth.py         # JWT verification
│   │   ├── supabase_client.py  # Supabase REST client
│   │   ├── schemas.py      # Pydantic models
│   │   ├── agent_core/     # LangGraph agent
│   │   ├── cache/          # SQLite cache
│   │   ├── fast_gate/      # LightGBM fast-gate
│   │   └── graph_engine/   # Domain graph engine
│   ├── supabase_pairing_migration.sql
│   └── supabase_scans_migration.sql
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   └── popup/
├── frontend/
│   ├── user-portal/
│   │   ├── index.html
│   │   ├── dashboard.html
│   │   ├── js/config.js    # Environment-aware config
│   │   └── ...
│   └── admin/
└── dashboard/
    └── app.py              # Streamlit SOC dashboard (local only)
```