-- The browser custody console and the primary backend recognize the same
-- verified OIDC principal. Their user and organization keys remain stable
-- because approved changes and sealed certificate envelopes reference them.

ALTER TABLE public.console_sso_identities
    ALTER COLUMN issuer TYPE text COLLATE "C",
    ALTER COLUMN subject TYPE text COLLATE "C",
    DROP CONSTRAINT console_sso_identities_user_id_key,
    DROP CONSTRAINT console_sso_identities_issuer_check;

ALTER TABLE public.console_sso_identities
    ADD CONSTRAINT console_sso_identities_user_issuer_key UNIQUE (user_id, issuer),
    ADD CONSTRAINT console_sso_identities_issuer_check
        CHECK (issuer ~ '^https://' AND octet_length(issuer) <= 1024);

-- The primary profile requires an e-mail even when the provider never supplied
-- one. Reserve @custody.invalid for non-routable labels on SSO key projections.
-- The label never participates in linking or in OIDC authentication.
ALTER TABLE public.console_users
    ADD CONSTRAINT console_users_custody_label_check CHECK (
        email NOT LIKE '%@custody.invalid' OR (
            origin = 'sso'
            AND id ~ '^user:[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
            AND email = 'custody-' || substr(id, 6) || '@custody.invalid'
        )
    );

CREATE TABLE custody.primary_organizations (
    custody_id uuid PRIMARY KEY REFERENCES custody.console_organizations (id),
    primary_id text NOT NULL UNIQUE REFERENCES public.console_organizations (id)
);

CREATE TABLE custody.primary_users (
    custody_id uuid PRIMARY KEY REFERENCES custody.console_users (id),
    primary_id text NOT NULL UNIQUE REFERENCES public.console_users (id)
);

REVOKE ALL ON custody.primary_organizations, custody.primary_users
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;

CREATE FUNCTION custody.project_oidc_user(p_custody_id uuid)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    browser_org uuid;
    browser_org_name text;
    browser_name text;
    browser_disabled_at timestamptz;
    target_org text;
    target_user text;
    matched_user text;
    matches_count bigint;
    main_enabled boolean;
BEGIN
    -- All projections of this organization share a lock, including the
    -- first one which reserves its primary organization id.
    SELECT u.organization_id, o.name, u.display_name, u.disabled_at
    INTO STRICT browser_org, browser_org_name, browser_name, browser_disabled_at
    FROM custody.console_users AS u
    JOIN custody.console_organizations AS o ON o.id = u.organization_id
    WHERE u.id = p_custody_id
    FOR NO KEY UPDATE OF o, u;

    SELECT m.primary_id INTO target_org
    FROM custody.primary_organizations AS m WHERE m.custody_id = browser_org;
    IF target_org IS NULL THEN
        target_org := browser_org::text;
        INSERT INTO public.console_organizations (id, name) VALUES (target_org, browser_org_name);
        INSERT INTO custody.primary_organizations (custody_id, primary_id)
        VALUES (browser_org, target_org);
    END IF;

    -- Resolve all aliases for the original user before choosing a primary
    -- account, so import order never makes us join unrelated identities.
    SELECT count(DISTINCT p.user_id), min(p.user_id) INTO matches_count, matched_user
    FROM custody.console_oidc_links AS c
    JOIN public.console_sso_identities AS p USING (issuer, subject)
    WHERE c.user_id = p_custody_id;
    SELECT m.primary_id INTO target_user
    FROM custody.primary_users AS m WHERE m.custody_id = p_custody_id;

    IF matches_count > 1 OR (target_user IS NOT NULL AND matched_user IS DISTINCT FROM target_user) THEN
        RAISE check_violation USING MESSAGE = 'conflicting OIDC identity projection';
    END IF;
    target_user := COALESCE(target_user, matched_user);

    IF target_user IS NULL THEN
        target_user := 'user:' || p_custody_id::text;
        main_enabled := browser_disabled_at IS NULL;
        INSERT INTO public.console_users
            (id, org_id, email, display_name, origin, enabled, webauthn_user_handle)
        VALUES (target_user, target_org, 'custody-' || p_custody_id::text || '@custody.invalid',
                browser_name, 'sso', main_enabled, uuid_send(gen_random_uuid()));
    ELSE
        SELECT u.enabled INTO main_enabled
        FROM public.console_users AS u
        WHERE u.id = target_user AND u.org_id = target_org AND u.origin = 'sso'
        FOR NO KEY UPDATE;
        IF NOT FOUND THEN
            RAISE check_violation USING MESSAGE = 'OIDC identity belongs to an unrelated primary account';
        END IF;
    END IF;

    INSERT INTO custody.primary_users (custody_id, primary_id) VALUES (p_custody_id, target_user)
    ON CONFLICT (custody_id) DO NOTHING;

    INSERT INTO public.console_sso_identities (issuer, subject, user_id)
    SELECT c.issuer, c.subject, target_user
    FROM custody.console_oidc_links AS c
    WHERE c.user_id = p_custody_id AND NOT EXISTS (
        SELECT 1 FROM public.console_sso_identities AS p
        WHERE p.issuer = c.issuer AND p.subject = c.subject AND p.user_id = target_user
    );

    IF NOT main_enabled THEN
        UPDATE custody.console_users SET disabled_at = clock_timestamp()
        WHERE id = p_custody_id AND disabled_at IS NULL;
    ELSIF browser_disabled_at IS NOT NULL THEN
        UPDATE public.console_users SET enabled = false, updated_at = clock_timestamp()
        WHERE id = target_user;
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION custody.project_oidc_user(uuid)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;

CREATE FUNCTION custody.project_new_oidc_link()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM custody.project_oidc_user(NEW.user_id);
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION custody.project_new_oidc_link()
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;

CREATE TRIGGER project_custody_oidc_link
    AFTER INSERT ON custody.console_oidc_links
    FOR EACH ROW EXECUTE FUNCTION custody.project_new_oidc_link();

CREATE FUNCTION custody.sync_browser_user_disabled()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.disabled_at IS NULL THEN
        IF EXISTS (SELECT 1 FROM custody.primary_users WHERE custody_id = NEW.id) THEN
            RAISE check_violation USING MESSAGE = 'linked OIDC accounts cannot be re-enabled on one side';
        END IF;
    ELSE
        UPDATE public.console_users AS u
        SET enabled = false, updated_at = clock_timestamp()
        FROM custody.primary_users AS m
        WHERE m.custody_id = NEW.id AND u.id = m.primary_id AND u.enabled;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION custody.sync_primary_user_disabled()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.enabled THEN
        IF EXISTS (SELECT 1 FROM custody.primary_users WHERE primary_id = NEW.id) THEN
            RAISE check_violation USING MESSAGE = 'linked OIDC accounts cannot be re-enabled on one side';
        END IF;
    ELSE
        UPDATE custody.console_users AS u
        SET disabled_at = clock_timestamp()
        FROM custody.primary_users AS m
        WHERE m.primary_id = NEW.id AND u.id = m.custody_id AND u.disabled_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION custody.sync_browser_user_disabled(), custody.sync_primary_user_disabled()
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;

CREATE TRIGGER sync_browser_user_disabled
    AFTER UPDATE OF disabled_at ON custody.console_users
    FOR EACH ROW WHEN (OLD.disabled_at IS DISTINCT FROM NEW.disabled_at)
    EXECUTE FUNCTION custody.sync_browser_user_disabled();

CREATE TRIGGER sync_primary_user_disabled
    AFTER UPDATE OF enabled ON public.console_users
    FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled)
    EXECUTE FUNCTION custody.sync_primary_user_disabled();

-- Older authorizations do not become durable primary admin memberships. This
-- only preserves identity and the disabled flag, with roles still determined by
-- each authenticated operation's current policy and any existing quorum.
DO $backfill_oidc$
DECLARE
    browser_user uuid;
BEGIN
    FOR browser_user IN SELECT DISTINCT user_id FROM custody.console_oidc_links ORDER BY user_id
    LOOP
        PERFORM custody.project_oidc_user(browser_user);
    END LOOP;
END;
$backfill_oidc$;

-- Resolve the primary tenant for a custody administrator reviewing an
-- existing quorum workflow with the same browser session. A lease and a
-- durable local quorum membership are both required.
CREATE FUNCTION custody.primary_admin_org(
    browser_user uuid, browser_org uuid, browser_session uuid, browser_issuer text
) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT org_map.primary_id
    FROM custody.console_sessions AS session
    JOIN custody.console_users AS browser ON browser.id = session.user_id
    JOIN custody.console_oidc_links AS link ON link.user_id = browser.id
    JOIN custody.primary_organizations AS org_map ON org_map.custody_id = browser.organization_id
    JOIN custody.primary_users AS user_map ON user_map.custody_id = browser.id
    JOIN public.console_sso_identities AS identity
        ON identity.issuer = link.issuer AND identity.subject = link.subject
        AND identity.user_id = user_map.primary_id
    JOIN public.console_users AS primary_user
        ON primary_user.id = user_map.primary_id AND primary_user.org_id = org_map.primary_id
    WHERE session.id = browser_session
      AND browser.id = browser_user AND browser.organization_id = browser_org
      AND browser.disabled_at IS NULL AND primary_user.enabled AND primary_user.origin = 'sso'
      AND link.issuer = browser_issuer AND link.last_oidc_admin
      AND session.oidc_registration IS NOT NULL
      AND session.oidc_admin_issued_at = link.last_oidc_issued_at
      AND session.expires_at > statement_timestamp()
      AND session.oidc_privileged_until > statement_timestamp()
      AND EXISTS (
          SELECT 1 FROM public.console_group_members AS membership
          JOIN public.console_groups AS quorum ON quorum.id = membership.group_id
          WHERE membership.user_id = primary_user.id AND membership.source = 'local'
            AND quorum.org_id = org_map.primary_id AND quorum.admin
      );
$$;

REVOKE ALL ON FUNCTION custody.primary_admin_org(uuid, uuid, uuid, text)
    FROM PUBLIC, sinete_vault, sinete_edge, sinete_console;
GRANT EXECUTE ON FUNCTION custody.primary_admin_org(uuid, uuid, uuid, text)
    TO sinete_console;
