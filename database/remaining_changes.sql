ALTER TABLE public.notice_reviews
    ADD COLUMN IF NOT EXISTS lawyer_review_status text NOT NULL DEFAULT 'not_required',
    ADD COLUMN IF NOT EXISTS lawyer_review_name text,
    ADD COLUMN IF NOT EXISTS lawyer_reviewed_at timestamptz,
    ADD COLUMN IF NOT EXISTS lawyer_approved_template_hash text,
    ADD COLUMN IF NOT EXISTS manual_sent_at timestamptz,
    ADD COLUMN IF NOT EXISTS manual_sent_by text,
    ADD COLUMN IF NOT EXISTS manual_sent_note text,
    ADD COLUMN IF NOT EXISTS partner_match boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS sent_to_domain text;

CREATE TABLE IF NOT EXISTS public.authorized_partners (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    store_id uuid NOT NULL,
    partner_name text NOT NULL,
    partner_website text NOT NULL,
    relationship text,
    verified boolean NOT NULL DEFAULT false,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.authorized_partners ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.support_messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    sender_email text NOT NULL,
    store_url text,
    topic text NOT NULL,
    message text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.support_messages ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.copy_alerts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    store_id uuid NOT NULL,
    notice_id uuid,
    target_url text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    emailed_at timestamptz
);

ALTER TABLE public.copy_alerts ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS authorized_partners_store_id_idx
    ON public.authorized_partners (store_id);

CREATE INDEX IF NOT EXISTS support_messages_user_created_at_idx
    ON public.support_messages (user_id, created_at);

CREATE INDEX IF NOT EXISTS copy_alerts_store_emailed_at_idx
    ON public.copy_alerts (store_id, emailed_at);
