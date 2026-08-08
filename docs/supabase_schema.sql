-- SentinelSOC Supabase (Postgres) Schema
-- Run these statements directly in the Supabase Dashboard SQL Editor

-- 1. Users Table
CREATE TABLE IF NOT EXISTS public.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT UNIQUE NOT NULL,
    hashed_password TEXT NOT NULL,
    role TEXT DEFAULT 'analyst',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Alerts Table
CREATE TABLE IF NOT EXISTS public.alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    timestamp TIMESTAMPTZ DEFAULT NOW(),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    confidence_score FLOAT8 NOT NULL,
    status TEXT DEFAULT 'NEW'
);

-- 3. Incidents Table
CREATE TABLE IF NOT EXISTS public.incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    attack_path JSONB,
    recommended_action TEXT,
    risk_score FLOAT8,
    decision TEXT,
    approved_by TEXT,
    report_text TEXT,
    status TEXT DEFAULT 'OPEN'
);

-- Indexes for optimal querying
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON public.alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON public.incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_decision ON public.incidents(decision);
