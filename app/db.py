import os
import sqlite3
from contextlib import contextmanager
from . import config as c

@contextmanager
def db():
    conn = sqlite3.connect(c.DB, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with db() as conn:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT,
          telegram_id INTEGER UNIQUE, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), expires INTEGER);
        CREATE TABLE IF NOT EXISTS shop_web_checkout_sessions (
          session_hash TEXT PRIMARY KEY REFERENCES sessions(token) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS shop_id_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
          allow_new_accounts INTEGER NOT NULL CHECK(allow_new_accounts IN (0,1)),
          version INTEGER NOT NULL CHECK(version>0),updated INTEGER NOT NULL,config_hash TEXT,
          CHECK((enabled=0 AND config_hash IS NULL) OR (enabled=1 AND config_hash IS NOT NULL)));
        CREATE TABLE IF NOT EXISTS shop_id_links (
          subject TEXT PRIMARY KEY,user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
          telegram_id INTEGER NOT NULL UNIQUE,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS shop_id_requests (
          request_hash TEXT PRIMARY KEY,browser_hash TEXT NOT NULL UNIQUE,
          mode TEXT NOT NULL CHECK(mode IN ('signin','link')),
          local_user_id INTEGER REFERENCES users(id),local_session_hash TEXT,
          policy_version INTEGER NOT NULL,config_hash TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,
          subject TEXT,telegram_id INTEGER,approved_at INTEGER,
          CHECK((mode='signin' AND local_user_id IS NULL AND local_session_hash IS NULL)
            OR (mode='link' AND local_user_id IS NOT NULL AND local_session_hash IS NOT NULL)),
          CHECK((subject IS NULL AND telegram_id IS NULL AND approved_at IS NULL)
            OR (subject IS NOT NULL AND telegram_id IS NOT NULL AND approved_at IS NOT NULL)));
        CREATE INDEX IF NOT EXISTS shop_id_requests_expiry ON shop_id_requests(expires);
        CREATE TABLE IF NOT EXISTS shop_id_sessions (
          session_hash TEXT PRIMARY KEY REFERENCES sessions(token) ON DELETE CASCADE,
          user_id INTEGER NOT NULL REFERENCES users(id),config_hash TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS shop_id_sessions_user ON shop_id_sessions(user_id);
        CREATE TABLE IF NOT EXISTS vpn_miniapp_proofs (
          proof_hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS vpn_miniapp_proof_expiry ON vpn_miniapp_proofs(expires);
        CREATE INDEX IF NOT EXISTS vpn_miniapp_session ON vpn_miniapp_proofs(session_hash);
        CREATE TABLE IF NOT EXISTS vpn_flow_handoffs (
          ticket_hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
          link_version INTEGER NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS vpn_flow_handoffs_expiry ON vpn_flow_handoffs(expires);
        CREATE INDEX IF NOT EXISTS vpn_flow_handoffs_session ON vpn_flow_handoffs(session_hash,subscription_id);
        CREATE TABLE IF NOT EXISTS tickets (
          token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), expires INTEGER);
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
          token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          created INTEGER NOT NULL, expires INTEGER NOT NULL, consumed INTEGER);
        CREATE INDEX IF NOT EXISTS password_reset_user ON password_reset_tokens(user_id,created);
        CREATE TABLE IF NOT EXISTS support_cases (
          id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
          order_id TEXT REFERENCES orders(id), request_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
          subject TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('open','waiting_staff','waiting_customer','closed')),
          version INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL, updated INTEGER NOT NULL,
          UNIQUE(user_id,request_id));
        CREATE INDEX IF NOT EXISTS support_cases_queue ON support_cases(status,updated,id);
        CREATE TABLE IF NOT EXISTS support_messages (
          id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES support_cases(id) ON DELETE CASCADE,
          actor_type TEXT NOT NULL CHECK(actor_type IN ('customer','staff')), actor_id INTEGER,
          body TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS support_messages_case ON support_messages(case_id,id);
        CREATE TABLE IF NOT EXISTS ads_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), accepting INTEGER NOT NULL CHECK(accepting IN (0,1)),
          amount INTEGER NOT NULL CHECK(amount>0), hours INTEGER NOT NULL CHECK(hours>0),
          instructions TEXT NOT NULL, version INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ads_requests (
          id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), request_id TEXT NOT NULL,
          channel TEXT NOT NULL, comment TEXT NOT NULL, amount INTEGER NOT NULL, hours INTEGER NOT NULL,
          policy_version INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','canceled')),
          reason TEXT NOT NULL DEFAULT '', version INTEGER NOT NULL DEFAULT 1,
          created INTEGER NOT NULL, updated INTEGER NOT NULL, UNIQUE(user_id,request_id));
        DROP INDEX IF EXISTS ads_open_channel;
        CREATE INDEX IF NOT EXISTS ads_channel_lookup ON ads_requests(user_id,channel,state);
        CREATE INDEX IF NOT EXISTS ads_request_queue ON ads_requests(state,created,id);
        CREATE TABLE IF NOT EXISTS ads_events (
          id INTEGER PRIMARY KEY, request_id TEXT REFERENCES ads_requests(id),
          actor TEXT NOT NULL, action TEXT NOT NULL, created INTEGER NOT NULL, details TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ads_payment_entries (
          id INTEGER PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE,
          request_id TEXT NOT NULL REFERENCES ads_requests(id),
          kind TEXT NOT NULL CHECK(kind IN ('receipt','refund')),
          amount INTEGER NOT NULL CHECK(amount>0), reference TEXT NOT NULL UNIQUE,
          note TEXT NOT NULL, fingerprint TEXT NOT NULL, created INTEGER NOT NULL,
          UNIQUE(request_id,kind));
        CREATE TABLE IF NOT EXISTS ads_sites (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
          verified INTEGER NOT NULL CHECK(verified IN (0,1)), note TEXT NOT NULL,
          version INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ads_placements (
          request_id TEXT PRIMARY KEY REFERENCES ads_requests(id), site_id TEXT NOT NULL REFERENCES ads_sites(id),
          site_name TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('active','paused','finished')),
          version INTEGER NOT NULL, allocated_seconds INTEGER NOT NULL CHECK(allocated_seconds>0),
          used_seconds INTEGER NOT NULL CHECK(used_seconds>=0), segment_started INTEGER,
          started INTEGER NOT NULL, finished INTEGER, updated INTEGER NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS ads_exclusive_site ON ads_placements(site_id) WHERE state IN ('active','paused');
        CREATE TABLE IF NOT EXISTS ads_placement_actions (
          operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES ads_requests(id),
          action TEXT NOT NULL, fingerprint TEXT NOT NULL, note TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ads_bookings (
          request_id TEXT PRIMARY KEY REFERENCES ads_requests(id), site_id TEXT NOT NULL REFERENCES ads_sites(id),
          site_name TEXT NOT NULL, starts_at INTEGER NOT NULL, ends_at INTEGER NOT NULL CHECK(ends_at>starts_at),
          state TEXT NOT NULL CHECK(state IN ('reserved','consumed','canceled')), version INTEGER NOT NULL,
          created INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS ads_booking_slots ON ads_bookings(site_id,state,starts_at,ends_at);
        CREATE TRIGGER IF NOT EXISTS ads_booking_insert BEFORE INSERT ON ads_bookings
          WHEN NEW.state='reserved' AND EXISTS(SELECT 1 FROM ads_bookings b WHERE b.site_id=NEW.site_id AND b.state='reserved' AND b.request_id!=NEW.request_id AND b.starts_at<NEW.ends_at AND b.ends_at>NEW.starts_at)
          BEGIN SELECT RAISE(ABORT,'overlapping_ads_booking'); END;
        CREATE TRIGGER IF NOT EXISTS ads_booking_update BEFORE UPDATE OF site_id,starts_at,ends_at,state ON ads_bookings
          WHEN NEW.state='reserved' AND EXISTS(SELECT 1 FROM ads_bookings b WHERE b.site_id=NEW.site_id AND b.state='reserved' AND b.request_id!=NEW.request_id AND b.starts_at<NEW.ends_at AND b.ends_at>NEW.starts_at)
          BEGIN SELECT RAISE(ABORT,'overlapping_ads_booking'); END;
        CREATE TABLE IF NOT EXISTS ads_booking_actions (
          operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES ads_requests(id),
          action TEXT NOT NULL CHECK(action IN ('reserve','cancel','reschedule')), fingerprint TEXT NOT NULL,
          note TEXT NOT NULL, details TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ads_expenses (
          id TEXT PRIMARY KEY, amount INTEGER NOT NULL CHECK(amount>0),
          category TEXT NOT NULL CHECK(category IN ('server','commission','marketing','other')),
          incurred_at INTEGER NOT NULL, reference TEXT NOT NULL, note TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('recorded','void')), version INTEGER NOT NULL,
          created INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS ads_expense_reference ON ads_expenses(reference) WHERE state='recorded';
        CREATE INDEX IF NOT EXISTS ads_expense_period ON ads_expenses(incurred_at,id);
        CREATE TABLE IF NOT EXISTS ads_expense_actions (
          operation_id TEXT PRIMARY KEY, expense_id TEXT NOT NULL REFERENCES ads_expenses(id),
          action TEXT NOT NULL CHECK(action IN ('create','void')), fingerprint TEXT NOT NULL,
          note TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS ads_expense_void ON ads_expense_actions(expense_id) WHERE action='void';
        CREATE TABLE IF NOT EXISTS plans (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, days INTEGER NOT NULL CHECK(days > 0),
          price INTEGER NOT NULL CHECK(price > 0), stars INTEGER NOT NULL CHECK(stars > 0),
          enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
          version INTEGER NOT NULL DEFAULT 1, position INTEGER NOT NULL, updated INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS plan_changes (
          id INTEGER PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), created INTEGER NOT NULL,
          before_data TEXT NOT NULL, after_data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS orders (
          id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), protocol TEXT NOT NULL,
          plan TEXT NOT NULL, days INTEGER NOT NULL, amount INTEGER NOT NULL,
          currency TEXT NOT NULL DEFAULT 'RUB', method TEXT NOT NULL DEFAULT 'manual', checkout_id TEXT,
          status TEXT NOT NULL DEFAULT 'pending', created INTEGER NOT NULL,
          payment_id TEXT UNIQUE, payment_url TEXT, receipt_email TEXT, target_expires INTEGER,
          attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0,
          error TEXT, notified INTEGER NOT NULL DEFAULT 0,
          plan_version INTEGER NOT NULL DEFAULT 1, plan_name TEXT);
        CREATE TABLE IF NOT EXISTS servers (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, location TEXT NOT NULL DEFAULT '',
          protocol TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'disabled', capacity INTEGER NOT NULL DEFAULT 0,
          settings TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL,
          health TEXT NOT NULL DEFAULT 'unknown', checked_at INTEGER, error_code TEXT);
        CREATE TABLE IF NOT EXISTS tuic_credentials (
          server_id TEXT NOT NULL REFERENCES servers(id), credential_id TEXT NOT NULL,
          password TEXT NOT NULL, PRIMARY KEY(server_id,credential_id));
        CREATE TABLE IF NOT EXISTS hysteria2_credentials (
          server_id TEXT NOT NULL REFERENCES servers(id), credential_id TEXT NOT NULL,
          password TEXT NOT NULL, PRIMARY KEY(server_id,credential_id));
        CREATE TABLE IF NOT EXISTS wgdashboard_keys (
          server_id TEXT NOT NULL REFERENCES servers(id), credential_id TEXT NOT NULL,
          private_key TEXT NOT NULL, PRIMARY KEY(server_id,credential_id));
        CREATE TABLE IF NOT EXISTS wgdashboard_expirations (
          server_id TEXT NOT NULL REFERENCES servers(id), credential_id TEXT NOT NULL,
          job_id TEXT NOT NULL, target_expires INTEGER NOT NULL, updated INTEGER NOT NULL,
          PRIMARY KEY(server_id,credential_id), UNIQUE(server_id,job_id));
        CREATE TABLE IF NOT EXISTS server_routing_policy (
          id INTEGER PRIMARY KEY CHECK(id=1),strategy TEXT NOT NULL CHECK(strategy IN ('least_count','utilization')),
          reserve_enabled INTEGER NOT NULL CHECK(reserve_enabled IN (0,1)),
          require_recent INTEGER NOT NULL CHECK(require_recent IN (0,1)),max_age_minutes INTEGER NOT NULL CHECK(max_age_minutes BETWEEN 1 AND 1440),
          monitor_enabled INTEGER NOT NULL CHECK(monitor_enabled IN (0,1)),
          monitor_interval_minutes INTEGER NOT NULL CHECK(monitor_interval_minutes BETWEEN 1 AND 1440),
          monitor_batch INTEGER NOT NULL CHECK(monitor_batch BETWEEN 1 AND 4),
          version INTEGER NOT NULL CHECK(version>0),updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS server_routing_nodes (
          server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
          priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 1000),
          reserve INTEGER NOT NULL CHECK(reserve IN (0,1)),accept_new INTEGER NOT NULL CHECK(accept_new IN (0,1)),
          version INTEGER NOT NULL CHECK(version>0),updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS server_probe_history (
          id INTEGER PRIMARY KEY,server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
          server_version INTEGER NOT NULL,checked_at INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('ok','error')),
          duration_ms INTEGER NOT NULL CHECK(duration_ms BETWEEN 0 AND 30000),
          source TEXT NOT NULL CHECK(source IN ('manual','automatic')));
        CREATE INDEX IF NOT EXISTS server_probe_history_node ON server_probe_history(server_id,id);
        CREATE TABLE IF NOT EXISTS server_changes (
          id INTEGER PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), created INTEGER NOT NULL,
          action TEXT NOT NULL, version INTEGER NOT NULL);
        -- Keep a separate, non-FK record of an owner-confirmed remote revoke.
        -- It survives permitted local cleanup and prevents accidental purge of
        -- legacy records marked revoked without a verified panel operation.
        CREATE TABLE IF NOT EXISTS admin_subscription_revocations (
          subscription_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
          protocol TEXT NOT NULL, server_id TEXT, revoked_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS subscriptions (
          id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), protocol TEXT NOT NULL,
          expires INTEGER NOT NULL, state TEXT NOT NULL, secret TEXT,
          reminder INTEGER NOT NULL DEFAULT 0, server_id TEXT REFERENCES servers(id), UNIQUE(user_id, protocol));
        CREATE TABLE IF NOT EXISTS coupons (
          id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, percent INTEGER NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0,
          max_uses INTEGER NOT NULL DEFAULT 100, plan_id TEXT REFERENCES plans(id),
          protocol TEXT NOT NULL DEFAULT 'all', version INTEGER NOT NULL DEFAULT 1,
          created INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS coupon_uses (
          coupon_id TEXT NOT NULL REFERENCES coupons(id), user_id INTEGER NOT NULL REFERENCES users(id),
          order_id TEXT NOT NULL UNIQUE REFERENCES orders(id), created INTEGER NOT NULL,
          PRIMARY KEY(coupon_id,user_id));
        CREATE TABLE IF NOT EXISTS partner_events (
          event_id TEXT PRIMARY KEY, telegram_id INTEGER NOT NULL, promo_code TEXT NOT NULL,
          payload_hash TEXT NOT NULL, received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS partner_events_lookup ON partner_events(telegram_id,promo_code,expires_at);
        CREATE TABLE IF NOT EXISTS coupon_changes (
          id INTEGER PRIMARY KEY, coupon_id TEXT NOT NULL REFERENCES coupons(id), created INTEGER NOT NULL,
          before_data TEXT NOT NULL, after_data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS referral_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
          days INTEGER NOT NULL DEFAULT 7, max_invites INTEGER NOT NULL DEFAULT 100,
          min_rub INTEGER NOT NULL DEFAULT 199, min_stars INTEGER NOT NULL DEFAULT 150,
          version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO referral_policy(id) VALUES (1);
        CREATE TABLE IF NOT EXISTS referral_policy_changes (
          id INTEGER PRIMARY KEY, created INTEGER NOT NULL, before_data TEXT NOT NULL, after_data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS referral_codes (
          user_id INTEGER PRIMARY KEY REFERENCES users(id), code TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS referral_bindings (
          invitee_id INTEGER PRIMARY KEY REFERENCES users(id), inviter_id INTEGER NOT NULL REFERENCES users(id),
          days INTEGER NOT NULL, min_rub INTEGER NOT NULL, min_stars INTEGER NOT NULL,
          policy_version INTEGER NOT NULL, created INTEGER NOT NULL, CHECK(invitee_id!=inviter_id));
        CREATE INDEX IF NOT EXISTS referral_inviter ON referral_bindings(inviter_id);
        CREATE TABLE IF NOT EXISTS referral_rewards (
          invitee_id INTEGER PRIMARY KEY REFERENCES referral_bindings(invitee_id),
          inviter_id INTEGER NOT NULL REFERENCES users(id), order_id TEXT NOT NULL UNIQUE REFERENCES orders(id),
          days INTEGER NOT NULL, created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS referral_rewards_inviter ON referral_rewards(inviter_id);
        CREATE TABLE IF NOT EXISTS referral_redemptions (
          user_id INTEGER NOT NULL REFERENCES users(id), request_id TEXT NOT NULL,
          subscription_id TEXT NOT NULL REFERENCES subscriptions(id), order_id TEXT NOT NULL UNIQUE REFERENCES orders(id),
          days INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(user_id,request_id));
        CREATE TABLE IF NOT EXISTS trial_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
          days INTEGER NOT NULL DEFAULT 1, max_claims INTEGER NOT NULL DEFAULT 100,
          version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO trial_policy(id) VALUES (1);
        CREATE TABLE IF NOT EXISTS trial_claims (
          user_id INTEGER PRIMARY KEY REFERENCES users(id), order_id TEXT NOT NULL UNIQUE REFERENCES orders(id),
          protocol TEXT NOT NULL, created INTEGER NOT NULL, policy_version INTEGER NOT NULL, terms_snapshot TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS trial_policy_changes (
          id INTEGER PRIMARY KEY, created INTEGER NOT NULL, before_data TEXT NOT NULL, after_data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS flow_bridge_identities (
          mtproxy_uuid TEXT PRIMARY KEY, telegram_id INTEGER NOT NULL UNIQUE,
          shop_user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
          created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS flow_bridge_devices (
          shop_user_id INTEGER PRIMARY KEY REFERENCES users(id),
          client_hash CHAR(64) NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS mtproxy_web_requests (
          challenge TEXT PRIMARY KEY, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS flow_bridge_nonces (
          nonce_hash CHAR(64) PRIMARY KEY, expires INTEGER NOT NULL,
          created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS flow_bridge_nonces_expiry ON flow_bridge_nonces(expires);
        CREATE TABLE IF NOT EXISTS flow_auto_policy (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0
          CHECK(enabled IN (0,1)), days INTEGER NOT NULL DEFAULT 30 CHECK(days BETWEEN 1 AND 30),
          max_users INTEGER NOT NULL DEFAULT 100 CHECK(max_users BETWEEN 1 AND 100000),
          version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO flow_auto_policy(id) VALUES (1);
        -- Upgrade untouched 1-day defaults only; preserve every owner-edited policy.
        UPDATE flow_auto_policy SET days=30
          WHERE id=1 AND enabled=0 AND days=1 AND version=1 AND updated=0;
        CREATE TABLE IF NOT EXISTS flow_auto_grants (
          user_id INTEGER PRIMARY KEY REFERENCES users(id), 
          subscription_id TEXT NOT NULL UNIQUE REFERENCES subscriptions(id),
          target_expires INTEGER NOT NULL, policy_version INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('pending','active','expired','superseded')),
          created INTEGER NOT NULL, next_attempt INTEGER NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS flow_auto_queue ON flow_auto_grants(state,next_attempt,created);
        CREATE TABLE IF NOT EXISTS flow_guest_trials (
          device_hash TEXT PRIMARY KEY, secret_hash TEXT NOT NULL UNIQUE,
          user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
          network_hash TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS flow_guest_network ON flow_guest_trials(network_hash,created);
        CREATE TABLE IF NOT EXISTS cabinet_vpn_invoices (
          order_id TEXT PRIMARY KEY REFERENCES orders(id) ON DELETE CASCADE, refunded INTEGER);
        CREATE TABLE IF NOT EXISTS cabinet_vpn_limits (
          request_id TEXT PRIMARY KEY, digest TEXT NOT NULL, actor TEXT NOT NULL,
          subscription_id TEXT NOT NULL, previous_limit INTEGER NOT NULL,
          new_limit INTEGER NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS flow_owner_extensions (
          request_id TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id),
          subscription_id TEXT NOT NULL,
          before_expires INTEGER NOT NULL, target_expires INTEGER NOT NULL,
          days INTEGER NOT NULL CHECK(days BETWEEN 1 AND 365),
          reason TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('pending','applied')),
          created INTEGER NOT NULL, updated INTEGER NOT NULL,
          staff_id INTEGER);
        CREATE UNIQUE INDEX IF NOT EXISTS flow_owner_extensions_pending
          ON flow_owner_extensions(subscription_id) WHERE status='pending';
        CREATE TABLE IF NOT EXISTS flow_wireguard_links (
          subscription_id TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
          token_hash TEXT NOT NULL UNIQUE, token_secret TEXT NOT NULL,
          enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
          version INTEGER NOT NULL CHECK(version>0));
        CREATE TABLE IF NOT EXISTS flow_wireguard_versions (
          subscription_id TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS flow_wireguard_v2_versions (
          subscription_id TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS flow_wireguard_v3_versions (
          subscription_id TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS subscription_links (
          subscription_id TEXT PRIMARY KEY REFERENCES subscriptions(id), token_hash TEXT UNIQUE,
          token_secret TEXT, enabled INTEGER NOT NULL DEFAULT 0,
          follow_rotation INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1,
          created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS primary_rotations (
          id TEXT PRIMARY KEY, subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
          request_id TEXT NOT NULL, old_credential_id TEXT NOT NULL, new_credential_id TEXT NOT NULL,
          state TEXT NOT NULL DEFAULT 'revoking', created INTEGER NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0, error TEXT,
          UNIQUE(subscription_id,request_id));
        CREATE INDEX IF NOT EXISTS primary_rotations_queue ON primary_rotations(state,next_attempt);
        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY, subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
          request_id TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
          expires INTEGER NOT NULL DEFAULT 0, secret TEXT, created INTEGER NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0, error TEXT,
          UNIQUE(subscription_id,request_id));
        CREATE TABLE IF NOT EXISTS flow_wireguard_device_links (
          device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
          token_hash TEXT UNIQUE, token_secret TEXT,
          enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
          version INTEGER NOT NULL CHECK(version>0),
          CHECK((enabled=1 AND token_hash IS NOT NULL AND token_secret IS NOT NULL)
                OR (enabled=0 AND token_hash IS NULL AND token_secret IS NULL)));
        CREATE TABLE IF NOT EXISTS flow_wireguard_device_versions (
          device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS flow_wireguard_device_v2_versions (
          device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS flow_wireguard_device_v3_versions (
          device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
          fingerprint TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0));
        CREATE TABLE IF NOT EXISTS device_rotations (
          id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
          request_id TEXT NOT NULL, old_credential_id TEXT NOT NULL, new_credential_id TEXT NOT NULL,
          state TEXT NOT NULL DEFAULT 'revoking', created INTEGER NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0, error TEXT,
          UNIQUE(device_id,request_id));
        CREATE INDEX IF NOT EXISTS rotations_queue ON device_rotations(state,next_attempt);
        CREATE INDEX IF NOT EXISTS devices_subscription ON devices(subscription_id,state);
        CREATE TABLE IF NOT EXISTS staff_users (
          id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('owner','panel_operator','mtproxy_manager','finance','support')),
          enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)), created INTEGER NOT NULL,
          updated INTEGER NOT NULL, created_by INTEGER REFERENCES staff_users(id), last_login INTEGER);
        -- New roles use additive effective-role assignments; legacy rows are disabled
        -- for these accounts so a previous binary cannot grant broader fallback rights.
        CREATE TABLE IF NOT EXISTS staff_role_assignments (
          staff_id INTEGER PRIMARY KEY REFERENCES staff_users(id) ON DELETE CASCADE,
          role TEXT NOT NULL CHECK(role IN ('administrator','moderator')),
          enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
        CREATE TABLE IF NOT EXISTS staff_permission_limits (
          staff_id INTEGER PRIMARY KEY REFERENCES staff_users(id) ON DELETE CASCADE,
          permissions TEXT, version INTEGER NOT NULL CHECK(version>0), updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS staff_role_policies (
          role TEXT PRIMARY KEY CHECK(role IN ('administrator','moderator')),
          permissions TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0), updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS staff_sessions (
          token_hash TEXT PRIMARY KEY, staff_id INTEGER NOT NULL REFERENCES staff_users(id) ON DELETE CASCADE,
          created INTEGER NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS staff_sessions_expiry ON staff_sessions(expires);
        CREATE TABLE IF NOT EXISTS admin_audit (
          id INTEGER PRIMARY KEY, created INTEGER NOT NULL, staff_id INTEGER,
          actor_email TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, status INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS admin_audit_created ON admin_audit(created,id);
        CREATE TABLE IF NOT EXISTS audit (
          id INTEGER PRIMARY KEY, created INTEGER NOT NULL, action TEXT NOT NULL, order_id TEXT);
        CREATE TABLE IF NOT EXISTS shop_finance_entries (
          id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('expense','fee','refund')),
          category TEXT NOT NULL,currency TEXT NOT NULL CHECK(currency IN ('RUB','XTR')),
          amount_minor INTEGER NOT NULL CHECK(amount_minor>0),occurred_at INTEGER NOT NULL,
          order_id TEXT REFERENCES orders(id),reference TEXT NOT NULL,note TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('recorded','void')),version INTEGER NOT NULL CHECK(version>0),
          created INTEGER NOT NULL,staff_id INTEGER,UNIQUE(currency,reference));
        CREATE INDEX IF NOT EXISTS shop_finance_period ON shop_finance_entries(occurred_at,id);
        CREATE INDEX IF NOT EXISTS shop_finance_order ON shop_finance_entries(order_id,kind,state);
        CREATE TABLE IF NOT EXISTS shop_finance_actions (
          operation_id TEXT PRIMARY KEY,entry_id TEXT NOT NULL REFERENCES shop_finance_entries(id),
          action TEXT NOT NULL CHECK(action IN ('record','void')),fingerprint TEXT NOT NULL,
          note TEXT NOT NULL,created INTEGER NOT NULL,staff_id INTEGER,UNIQUE(entry_id,action));
        CREATE TABLE IF NOT EXISTS shop_runtime_settings (
          section TEXT PRIMARY KEY CHECK(section IN ('appearance','sales','notifications')),
          content TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0), updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS store_settings (
          id INTEGER PRIMARY KEY CHECK(id=1), support_text TEXT NOT NULL, terms_text TEXT NOT NULL,
          version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS update_checker (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
          check_time TEXT NOT NULL DEFAULT '21:00', timezone TEXT NOT NULL DEFAULT 'Europe/Moscow',
          version INTEGER NOT NULL DEFAULT 1, next_check INTEGER NOT NULL DEFAULT 0,
          last_attempt INTEGER, last_success INTEGER, error_code TEXT, release_json TEXT,
          etag TEXT NOT NULL DEFAULT '', failures INTEGER NOT NULL DEFAULT 0,
          retry_at INTEGER NOT NULL DEFAULT 0, lease_token TEXT, lease_until INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO update_checker(id) VALUES (1);
        CREATE TABLE IF NOT EXISTS bot_menu_settings (
          id INTEGER PRIMARY KEY CHECK(id=1), content TEXT NOT NULL,
          version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
        CREATE INDEX IF NOT EXISTS orders_user ON orders(user_id, created);
        CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
        ''')
        migrate_platega_policy(conn)
        if 'error' not in {r['name'] for r in conn.execute('PRAGMA table_info(flow_auto_grants)')}:
            conn.execute('ALTER TABLE flow_auto_grants ADD COLUMN error TEXT')
        # Additive migration for installations created before editable tariffs.
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(orders)')}
        if 'plan_version' not in columns:
            conn.execute('ALTER TABLE orders ADD COLUMN plan_version INTEGER NOT NULL DEFAULT 1')
        if 'plan_name' not in columns:
            conn.execute('ALTER TABLE orders ADD COLUMN plan_name TEXT')
        from .updates import migrate_schedule
        migrate_schedule(conn)
        migrate_booking_actions(conn)
        sub_columns = {row['name'] for row in conn.execute('PRAGMA table_info(subscriptions)')}
        if 'server_id' not in sub_columns:
            conn.execute('ALTER TABLE subscriptions ADD COLUMN server_id TEXT REFERENCES servers(id)')
        for column,definition in (('credential_id','TEXT'),('primary_key_state',"TEXT NOT NULL DEFAULT 'active'"),('rotation_error','TEXT')):
            if column not in sub_columns:
                conn.execute('ALTER TABLE subscriptions ADD COLUMN '+column+' '+definition)
        if 'wg_configuration' not in sub_columns:
            conn.execute("ALTER TABLE subscriptions ADD COLUMN wg_configuration TEXT")
            # An unattempted grant has never touched the original interface.
            conn.execute("""UPDATE subscriptions SET wg_configuration='wg-guest'
                WHERE state='pending' AND secret IS NULL AND id IN (
                    SELECT g.subscription_id FROM flow_auto_grants g
                    JOIN flow_guest_trials t ON t.user_id=g.user_id
                    WHERE g.state='pending' AND g.attempts=0)
                AND NOT EXISTS (SELECT 1 FROM wgdashboard_keys k
                    WHERE k.server_id=subscriptions.server_id AND k.credential_id=subscriptions.id)""")
        conn.execute('CREATE INDEX IF NOT EXISTS subscriptions_server ON subscriptions(server_id,state,expires)')
        device_columns = {row['name'] for row in conn.execute('PRAGMA table_info(devices)')}
        if 'credential_id' not in device_columns:
            conn.execute('ALTER TABLE devices ADD COLUMN credential_id TEXT')
        for row in conn.execute('SELECT d.id,d.secret,s.secret AS parent_secret FROM devices d JOIN subscriptions s ON s.id=d.subscription_id WHERE d.credential_id IS NULL').fetchall():
            if row['secret'] or row['parent_secret']:
                c.decrypt(row['secret'] or row['parent_secret'])  # Validate the existing key before encrypting migration data.
            conn.execute('UPDATE devices SET credential_id=? WHERE id=?',(c.encrypt(row['id']),row['id']))
        order_columns = {row['name'] for row in conn.execute('PRAGMA table_info(orders)')}
        promo_columns={'base_amount':'INTEGER','discount':'INTEGER NOT NULL DEFAULT 0',
            'promo_id':'TEXT REFERENCES coupons(id)','promo_code':'TEXT','promo_version':'INTEGER','promo_percent':'INTEGER'}
        for column,definition in promo_columns.items():
            if column not in order_columns:conn.execute('ALTER TABLE orders ADD COLUMN '+column+' '+definition)
        conn.execute('UPDATE orders SET base_amount=amount WHERE base_amount IS NULL')
        if 'kind' not in order_columns:
            conn.execute("ALTER TABLE orders ADD COLUMN kind TEXT NOT NULL DEFAULT 'purchase'")
        if 'access_source' not in sub_columns:
            conn.execute("ALTER TABLE subscriptions ADD COLUMN access_source TEXT NOT NULL DEFAULT 'purchase'")
        # Defaults preserve the four extra profiles promised by previous versions.
        for table in ('plans','orders','subscriptions'):
            existing = {row['name'] for row in conn.execute('PRAGMA table_info('+table+')')}
            if 'device_limit' not in existing:
                conn.execute('ALTER TABLE '+table+' ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 4 CHECK(device_limit BETWEEN 0 AND 20)')
        # Existing SQLite plans tables require positive prices. Keep their
        # constraints and represent genuinely free offers with an explicit flag.
        plan_columns = {row['name'] for row in conn.execute('PRAGMA table_info(plans)')}
        if 'is_free' not in plan_columns:
            conn.execute('ALTER TABLE plans ADD COLUMN is_free INTEGER NOT NULL DEFAULT 0 CHECK(is_free IN (0,1))')
        # Optional free-tier limits; zero means unlimited. Old paid plans are
        # unchanged. Columns are additive to protect deployed SQLite databases.
        plan_columns = {row['name'] for row in conn.execute('PRAGMA table_info(plans)')}
        for column, definition in {
            'free_activation_limit': 'INTEGER NOT NULL DEFAULT 0 CHECK(free_activation_limit BETWEEN 0 AND 1000000)',
            'free_traffic_gb': 'INTEGER NOT NULL DEFAULT 0 CHECK(free_traffic_gb BETWEEN 0 AND 10000)',
            'free_auto_renew': 'INTEGER NOT NULL DEFAULT 0 CHECK(free_auto_renew IN (0,1))',
            'free_max_renewals': 'INTEGER NOT NULL DEFAULT 0 CHECK(free_max_renewals BETWEEN 0 AND 12)',
        }.items():
            if column not in plan_columns:
                conn.execute('ALTER TABLE plans ADD COLUMN ' + column + ' ' + definition)
        order_columns = {row['name'] for row in conn.execute('PRAGMA table_info(orders)')}
        if 'free_traffic_gb' not in order_columns:
            conn.execute('ALTER TABLE orders ADD COLUMN free_traffic_gb INTEGER NOT NULL DEFAULT 0')
        for column,definition in {
            'free_auto_renew': 'INTEGER NOT NULL DEFAULT 0',
            'free_max_renewals': 'INTEGER NOT NULL DEFAULT 0',
        }.items():
            if column not in order_columns:
                conn.execute('ALTER TABLE orders ADD COLUMN ' + column + ' ' + definition)
        subscription_columns = {row['name'] for row in conn.execute('PRAGMA table_info(subscriptions)')}
        if 'free_traffic_gb' not in subscription_columns:
            conn.execute('ALTER TABLE subscriptions ADD COLUMN free_traffic_gb INTEGER NOT NULL DEFAULT 0')
        for column,definition in {
            'free_plan_id': 'TEXT',
            'free_auto_renew': 'INTEGER NOT NULL DEFAULT 0',
            'free_max_renewals': 'INTEGER NOT NULL DEFAULT 0',
            'free_renewals_used': 'INTEGER NOT NULL DEFAULT 0',
        }.items():
            if column not in subscription_columns:
                conn.execute('ALTER TABLE subscriptions ADD COLUMN ' + column + ' ' + definition)
        for position, plan in enumerate(c.PLANS):
            conn.execute('INSERT OR IGNORE INTO plans(id,name,days,price,stars,position) VALUES (?,?,?,?,?,?)',
                         (plan['id'], plan['name'], plan['days'], plan['price'], plan['stars'], position))
        conn.execute('INSERT OR IGNORE INTO store_settings(id,support_text,terms_text,version,updated) VALUES (1,?,?,1,0)',
                     (os.getenv('SUPPORT_TEXT','Напишите администратору магазина.'),os.getenv('TERMS_TEXT','')))
        # Меню создаётся один раз; будущие обновления кода не переписывают выбор владельца.
        from .bot_menu import DEFAULT_BUTTONS
        import json
        conn.execute('INSERT OR IGNORE INTO bot_menu_settings(id,content,version,updated) VALUES (1,?,1,0)',
                     (json.dumps(DEFAULT_BUTTONS,ensure_ascii=False),))
        conn.execute('UPDATE orders SET plan_name=(SELECT name FROM plans WHERE plans.id=orders.plan) WHERE plan_name IS NULL')

        # Записываем первые подтверждения атомарно с изменением заказа.
        # Историю старых заказов не восстанавливаем из текущих статусов.
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS order_milestones (
          order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
          event TEXT NOT NULL CHECK(event IN ('paid','issued')),
          recorded_at INTEGER NOT NULL,
          PRIMARY KEY(order_id,event));
        CREATE INDEX IF NOT EXISTS order_milestones_period ON order_milestones(recorded_at,event);
        CREATE TABLE IF NOT EXISTS order_history_state (
          id INTEGER PRIMARY KEY CHECK(id=1), recorded_since INTEGER NOT NULL);
        INSERT OR IGNORE INTO order_history_state(id,recorded_since)
          VALUES (1,CAST(strftime('%s','now') AS INTEGER));
        DROP TRIGGER IF EXISTS order_paid_insert;
        DROP TRIGGER IF EXISTS order_paid_update;
        CREATE TRIGGER IF NOT EXISTS order_paid_insert AFTER INSERT ON orders
        WHEN NEW.status='paid' AND NEW.kind='purchase' AND NEW.method IN ('manual','yookassa','sbp','platega','stars')
        BEGIN
          INSERT OR IGNORE INTO order_milestones VALUES (NEW.id,'paid',CAST(strftime('%s','now') AS INTEGER));
        END;
        CREATE TRIGGER IF NOT EXISTS order_paid_update AFTER UPDATE OF status ON orders
        WHEN NEW.status='paid' AND OLD.status!='paid' AND NEW.kind='purchase'
          AND NEW.method IN ('manual','yookassa','sbp','platega','stars')
        BEGIN
          INSERT OR IGNORE INTO order_milestones VALUES (NEW.id,'paid',CAST(strftime('%s','now') AS INTEGER));
        END;
        CREATE TRIGGER IF NOT EXISTS order_issued_insert AFTER INSERT ON orders
        WHEN NEW.status='active'
        BEGIN
          INSERT OR IGNORE INTO order_milestones VALUES (NEW.id,'issued',CAST(strftime('%s','now') AS INTEGER));
        END;
        CREATE TRIGGER IF NOT EXISTS order_issued_update AFTER UPDATE OF status ON orders
        WHEN NEW.status='active' AND OLD.status!='active'
        BEGIN
          INSERT OR IGNORE INTO order_milestones VALUES (NEW.id,'issued',CAST(strftime('%s','now') AS INTEGER));
        END;
        """)

        from . import cabinet_notices
        cabinet_notices.install(conn)
        from . import platega
        platega.install(conn)
        from . import vpn_portal, vpn_sales
        vpn_portal.install(conn)
        vpn_sales.install(conn)
        from . import wg_activity,vpn_lifecycle
        from . import wg_client_platform
        wg_client_platform.install(conn)
        wg_activity.install(conn)
        from . import vpn_plans
        vpn_plans.install(conn)
        vpn_lifecycle.install(conn)
        from . import wg_reset_grants
        wg_reset_grants.install(conn)
        from . import wg_fleet
        wg_fleet.create_schema(conn)


def reserve_deleted_user_id(conn, user_id):
    # Older databases use INTEGER PRIMARY KEY without AUTOINCREMENT.
    # Retain a monotonic high-water mark in the existing backed-up meta table.
    conn.execute("""INSERT INTO meta(key,value) VALUES ('deleted_user_id_highwater',?)
        ON CONFLICT(key) DO UPDATE SET value=CAST(MAX(CAST(meta.value AS INTEGER),
        CAST(excluded.value AS INTEGER)) AS TEXT)""", (str(user_id),))


def insert_user(conn, *, created, email=None, password=None, telegram_id=None):
    # Explicit ID allocation in one SQLite write statement: every production
    # account creation path uses this helper. Never reuse a removed user ID.
    return conn.execute("""INSERT INTO users(id,email,password,telegram_id,created)
        SELECT MAX(COALESCE((SELECT MAX(id) FROM users),0),
          COALESCE((SELECT CAST(value AS INTEGER) FROM meta
                    WHERE key='deleted_user_id_highwater'),0))+1,?,?,?,?""",
        (email, password, telegram_id, created)).lastrowid


def one(sql, args=()):
    with db() as conn:
        row = conn.execute(sql, args).fetchone()
        return dict(row) if row else None

def all_rows(sql, args=()):
    with db() as conn:
        return [dict(row) for row in conn.execute(sql, args).fetchall()]

def execute(sql, args=()):
    with db() as conn:
        return conn.execute(sql, args).lastrowid


def migrate_booking_actions(conn):
    """Расширение CHECK без изменения строк, отпечатков или порядка прежнего журнала."""
    definition=conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='ads_booking_actions'").fetchone()['sql']
    if "'reschedule'" in definition:return
    columns=[r['name'] for r in conn.execute('PRAGMA table_info(ads_booking_actions)')]
    extra=conn.execute("SELECT 1 FROM sqlite_master WHERE tbl_name='ads_booking_actions' AND type IN ('index','trigger') AND sql IS NOT NULL").fetchone()
    if columns!=['operation_id','request_id','action','fingerprint','note','details','created'] or extra:
        raise ValueError('Нестандартная схема журнала брони требует отдельного плана обновления')
    conn.execute('BEGIN IMMEDIATE')
    conn.execute("CREATE TABLE ads_booking_actions_v037 (operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES ads_requests(id),action TEXT NOT NULL CHECK(action IN ('reserve','cancel','reschedule')),fingerprint TEXT NOT NULL,note TEXT NOT NULL,details TEXT NOT NULL,created INTEGER NOT NULL)")
    conn.execute('INSERT INTO ads_booking_actions_v037(rowid,operation_id,request_id,action,fingerprint,note,details,created) SELECT rowid,operation_id,request_id,action,fingerprint,note,details,created FROM ads_booking_actions ORDER BY rowid')
    conn.execute('DROP TABLE ads_booking_actions')
    conn.execute('ALTER TABLE ads_booking_actions_v037 RENAME TO ads_booking_actions')


SHOP_PAYMENT_POLICY_SCHEMA = """
CREATE TABLE IF NOT EXISTS shop_payment_policy (
          id INTEGER PRIMARY KEY CHECK(id=1),web_mode TEXT NOT NULL CHECK(web_mode IN ('inherit','manual','yookassa','sbp','platega')),
          web_enabled INTEGER NOT NULL CHECK(web_enabled IN (0,1)),stars_enabled INTEGER NOT NULL CHECK(stars_enabled IN (0,1)),
          manual_text TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),updated INTEGER NOT NULL);
"""


def migrate_platega_policy(conn):
    conn.execute('BEGIN IMMEDIATE')
    table = conn.execute("SELECT sql FROM sqlite_master WHERE name='shop_payment_policy'").fetchone()
    if table is None:
        conn.execute(SHOP_PAYMENT_POLICY_SCHEMA)
    elif "'platega'" not in table['sql']:
        conn.execute('ALTER TABLE shop_payment_policy RENAME TO shop_payment_policy_legacy')
        conn.execute(SHOP_PAYMENT_POLICY_SCHEMA)
        conn.execute('INSERT INTO shop_payment_policy SELECT * FROM shop_payment_policy_legacy')
        conn.execute('DROP TABLE shop_payment_policy_legacy')
    conn.commit()
