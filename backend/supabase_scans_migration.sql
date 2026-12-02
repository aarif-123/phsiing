-- ============================================================================
-- Scans & Prevention Events Tables
-- Run in Supabase SQL Editor
-- ============================================================================

-- Enable UUID extension if not already enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ----------------------------------------------------------------------------
-- profiles table (referenced by scans.user_id)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text UNIQUE NOT NULL,
  full_name text,
  role text DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  updated_at timestamp with time zone NOT NULL DEFAULT now()
);

-- ----------------------------------------------------------------------------
-- scans table (system-of-record for all URL/email scan verdicts)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id text NOT NULL UNIQUE,
  user_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  redacted_url text NOT NULL,
  original_domain text,
  verdict text NOT NULL CHECK (verdict IN ('SAFE', 'SUSPICIOUS', 'PHISHING', 'UNKNOWN', 'BENIGN')),
  risk_score float NOT NULL DEFAULT 0,
  confidence float NOT NULL DEFAULT 0,
  evidence jsonb DEFAULT '{}'::jsonb,
  layer_reached text NOT NULL DEFAULT 'UNKNOWN',
  policy_decision text,
  cache_status text NOT NULL DEFAULT 'miss',
  source text NOT NULL DEFAULT 'CHROME_EXTENSION',
  is_prefetch boolean NOT NULL DEFAULT false,
  client_ip text,
  created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scans_scan_id ON public.scans(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON public.scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON public.scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON public.scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON public.scans(original_domain);

-- ----------------------------------------------------------------------------
-- prevention_events table (records block/allow/unlock actions taken)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.prevention_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id text NOT NULL UNIQUE,
  scan_id text REFERENCES public.scans(scan_id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('block', 'allow', 'unlock', 'prefetch', 'scan')),
  status text NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'failed', 'pending')),
  created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_prevention_events_event_id ON public.prevention_events(event_id);
CREATE INDEX IF NOT EXISTS idx_prevention_events_scan_id ON public.prevention_events(scan_id);
CREATE INDEX IF NOT EXISTS idx_prevention_events_created_at ON public.prevention_events(created_at DESC);

-- ----------------------------------------------------------------------------
-- Row Level Security (RLS)
-- ----------------------------------------------------------------------------
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prevention_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- Profiles: users can read their own profile, admins can read all
CREATE POLICY "Users can view own profile" ON public.profiles
  FOR SELECT USING (auth.uid() = id);
CREATE POLICY "Admins can view all profiles" ON public.profiles
  FOR SELECT USING (
    EXISTS (SELECT 1 FROM public.profiles WHERE id = auth.uid() AND role = 'ADMIN')
  );

-- Scans: users can view their own scans, service role can insert
CREATE POLICY "Users can view own scans" ON public.scans
  FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "Service role can insert scans" ON public.scans
  FOR INSERT WITH CHECK (true);
CREATE POLICY "Service role can view all scans" ON public.scans
  FOR SELECT USING (true);

-- Prevention events: users can view events for their own scans
CREATE POLICY "Users can view own prevention events" ON public.prevention_events
  FOR SELECT USING (
    EXISTS (SELECT 1 FROM public.scans WHERE scans.scan_id = prevention_events.scan_id AND scans.user_id = auth.uid())
  );
CREATE POLICY "Service role can insert prevention events" ON public.prevention_events
  FOR INSERT WITH CHECK (true);

-- ----------------------------------------------------------------------------
-- Grant permissions to service_role and authenticated
-- ----------------------------------------------------------------------------
GRANT ALL ON public.scans TO service_role;
GRANT ALL ON public.prevention_events TO service_role;
GRANT ALL ON public.profiles TO service_role;
GRANT SELECT ON public.scans TO authenticated;
GRANT SELECT ON public.prevention_events TO authenticated;
GRANT SELECT ON public.profiles TO authenticated;