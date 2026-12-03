-- Promote the existing organization lookup index so it can also support the
-- composite foreign key. The certificate ID is already globally unique.
DROP INDEX public.vault_a1_inventory_by_org;
CREATE UNIQUE INDEX vault_a1_inventory_by_org
    ON public.vault_a1_inventory (organization_id, id);

-- These records express proposed portal access only. The version stays
-- immutable when the underlying inventory record is replaced.
CREATE TABLE public.console_a1_usage_drafts (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    certificate_id uuid NOT NULL,
    version_id uuid NOT NULL,
    user_id uuid NOT NULL,
    application_id text NOT NULL CHECK (application_id <> ''),
    FOREIGN KEY (organization_id, certificate_id)
        REFERENCES public.vault_a1_inventory (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id)
        REFERENCES public.console_users (organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, certificate_id, version_id, user_id, application_id)
);

CREATE INDEX console_a1_usage_drafts_by_user
    ON public.console_a1_usage_drafts (organization_id, user_id);

REVOKE ALL ON public.console_a1_usage_drafts FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT SELECT, INSERT, DELETE ON public.console_a1_usage_drafts TO sinete_console;
