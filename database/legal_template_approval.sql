create table if not exists public.legal_template_approvals (
  id uuid primary key default gen_random_uuid(),
  template_hash text not null,
  lawyer_name text not null,
  letter_reference text not null,
  approved_on date not null,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);

alter table public.legal_template_approvals enable row level security;
alter table public.notice_reviews add column if not exists template_hash text;
