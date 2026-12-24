ALTER TABLE public.notice_reviews
    ADD COLUMN IF NOT EXISTS partner_match boolean DEFAULT false;

CREATE TABLE IF NOT EXISTS public.authorized_partners (
    id uuid PRIMARY KEY,
    user_id uuid,
    store_id uuid,
    partner_name text,
    partner_website text,
    relationship text,
    verified boolean DEFAULT false,
    created_at timestamptz DEFAULT now()
);

ALTER TABLE public.authorized_partners ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.support_messages (
    id uuid PRIMARY KEY,
    user_id uuid,
    sender_email text,
    store_url text,
    topic text,
    message text,
    created_at timestamptz DEFAULT now()
);

ALTER TABLE public.support_messages ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.copy_alerts (
    id uuid PRIMARY KEY,
    user_id uuid,
    store_id uuid,
    notice_id uuid,
    target_url text,
    created_at timestamptz DEFAULT now(),
    emailed_at timestamptz
);

ALTER TABLE public.copy_alerts ENABLE ROW LEVEL SECURITY;
