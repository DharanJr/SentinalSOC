# Setup Guide

## 1. Environment & Dependencies

```bash
python -m venv venv
# Activate virtual environment:
# Windows (PowerShell): .\venv\Scripts\activate.ps1
# Windows (CMD):        venv\Scripts\activate.bat
# Linux/macOS:          source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

> **IMPORTANT**: Always ensure the `venv` is activated (`(venv)`) before running any preprocessing, model training, database seeding, or API server commands.

## 2. Supabase (Postgres) Database Setup

1. Create a project at [https://supabase.com](https://supabase.com).
2. Copy your Project URL and anon / service key into `.env`:
   ```ini
   SUPABASE_URL=https://your-project.supabase.co
   SUPABASE_KEY=your-supabase-key
   ```
3. Open the **SQL Editor** in the Supabase Dashboard and run the contents of [docs/supabase_schema.sql](file:///E:/SentinelSOC/docs/supabase_schema.sql).
   This creates the 3 core tables: `users`, `alerts`, and `incidents`.

> **Auth Strategy Choice**: We use custom JWT authentication with bcrypt password hashing storing user credentials in the `users` table. This approach was chosen to maintain lightweight, deterministic role-based access control (`analyst` vs `admin`) with standard FastAPI dependency injection, without requiring complex client-side Supabase GoTrue Auth SDK wiring or RLS policies for a final-year scope.

## 3. Preprocess Data & Train Model

Ensure `(venv)` is activated:

```bash
# 1. Preprocess Module 3 Threat Detection data
python backend/ml/preprocess_data.py

# 2. Preprocess Module 4 Attack Investigation metadata
python backend/ml/preprocess_investigation_data.py

# 3. Train Module 3 Random Forest Classifier
python backend/ml/train_model.py
```

## 4. Run the Backend

```bash
uvicorn backend.main:app --reload
```
Interactive OpenAPI documentation will be available at `http://localhost:8000/docs`.

## 5. Run the React Frontend

```bash
cd frontend
npm install
npm run dev
```
The React dashboard will be running at `http://localhost:3000`.
