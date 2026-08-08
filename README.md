# AI-Powered Autonomous Security Operations Center (SOC)

Final-year project — rebuilt with FastAPI, Supabase (Postgres), scikit-learn, NetworkX, CrewAI, and a React + TypeScript + Vite + Tailwind CSS dashboard.

See `docs/MODULES.md` for a full explanation of every module and how they connect.
See `docs/SETUP.md` for install steps, Supabase schema setup, and dataset instructions.

## Quick start

### Backend (FastAPI + Supabase)
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # Configure SUPABASE_URL & SUPABASE_KEY
uvicorn backend.main:app --reload      # API on http://localhost:8000
```

### Frontend (React + Vite + TypeScript)
```bash
cd frontend
npm install
npm run dev                            # Frontend on http://localhost:3000
```

## Folder structure

```
SentinelSOC/
├── backend/
│   ├── main.py              # FastAPI entrypoint
│   ├── config.py            # Settings (.env loader)
│   ├── database.py          # Supabase Client setup
│   ├── models/              # Pydantic v2 schemas (users, alerts, incidents)
│   ├── auth/                # Module 1 — Auth & Access Control
│   ├── modules/             # Modules 2, 3, 4, 5, 6, 7, 8, 9 (core logic)
│   ├── agents/               # CrewAI multi-agent wiring
│   ├── routes/               # FastAPI API endpoints
│   └── ml/                   # Model training / inference (Module 3)
├── frontend/                # Module 10 — React + TypeScript + Vite UI
├── datasets/                  # Datasets & download instructions
├── docs/                      # MODULES.md, SETUP.md, supabase_schema.sql
└── tests/
```
