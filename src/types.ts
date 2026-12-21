/**
 * Shared domain contracts, Worker environment augmentations, and handler signatures for `freelay`.
 *
 * Wrangler generates `Cloudflare.Env` from `wrangler.jsonc` bindings and plain vars, while Wrangler
 * secrets are injected at runtime without appearing in `wrangler.jsonc`. Augmenting
 * `Cloudflare.Env` here ensures `Env` and `ProvidedEnv` expose all secrets with strict typing
 * without hand-editing the generated `worker-configuration.d.ts`.
 */
declare global {
  namespace Cloudflare {
    interface Env {
      /** Verified personal destination email address for the single-tenant owner. */
      OWNER_EMAIL: string;
      /** Optional outbound display name; empty string keeps `From` as bare alias email to avoid leaking identity. */
      OWNER_DISPLAY_NAME?: string;
      /** Optional comma-separated names scrubbed from quoted outbound replies. */
      OWNER_REDACT_NAMES?: string;
      /** Full-access secret for management APIs, Web UI sessions, and fallback HMAC key derivation. */
      ADMIN_API_KEY: string;
      /** Least-privilege secret restricted strictly to Bitwarden alias creation endpoints. */
      BITWARDEN_API_KEY: string;
      /** Optional dedicated >=32-character secret for HKDF signing; defaults to `ADMIN_API_KEY`. */
      HMAC_SECRET?: string;
      /** Optional destination-restricted `send_email` binding for Flow A and Flow C owner delivery. */
      OWNER_EMAIL_SENDER?: SendEmail;
    }
  }

  /**
   * Extends global `Env` with `Cloudflare.Env` secret augmentations because `worker-configuration.d.ts`
   * declares `interface Env extends __BaseEnv_Env {}` directly rather than extending `Cloudflare.Env`.
   */
  interface Env extends Cloudflare.Env {}
}

/** Authorization scope distinguishing full admin credentials from create-only Bitwarden keys. */
export type AuthScope = "admin" | "bitwarden";

/** Runtime catch-all policy controlling how unknown `@ALIAS_DOMAIN` recipients are handled. */
export type CatchAllMode = "disabled" | "rules" | "all";

/** Runtime policy controlling inbound tracking-pixel and URL-tracker stripping. */
export type TrackerStrippingMode = "disabled" | "pixels_only" | "full";

/** Lifetime privacy-preserving aggregate counters stored in the single-row `tracker_stats` table. */
export interface TrackerProtectionStats {
  emails_cleaned: number;
  pixels_stripped: number;
  params_stripped: number;
  redirects_unwrapped: number;
  updated_at: string | null;
}

/** Combined tracker-protection configuration and lifetime metrics returned by the management API. */
export interface TrackerProtectionConfig {
  mode: TrackerStrippingMode;
  stats: TrackerProtectionStats;
}

/** Per-message counts emitted by `stripEmailTrackers()` for telemetry and response headers. */
export interface TrackerStripResultStats {
  pixelsStripped: number;
  paramsStripped: number;
  redirectsUnwrapped: number;
  linksCleaned: number;
}

/** Strategy for prefixing newly generated random aliases with a brand/hostname token. */
export type AliasPrefixMode = "hostname" | "random";

/** Database-backed wildcard catch-all rule record. */
export interface CatchAllRuleRecord {
  id: string;
  pattern: string;
  enabled: boolean;
  note: string;
  created_at: string;
}

/** Combined catch-all runtime configuration including policy mode, rules, and deleted-alias tombstones. */
export interface CatchAllConfig {
  mode: CatchAllMode;
  rules: CatchAllRuleRecord[];
  blocked_local_parts: string[];
}

/** Persisted alias metadata record stored in D1 (`aliases` table). */
export interface AliasRecord {
  id: string;
  local_part: string;
  domain: string;
  email: string;
  enabled: boolean;
  unsub_version: number;
  note: string;
  source_hostname: string;
  inbound_count: number;
  outbound_count: number;
  pixels_stripped_count: number;
  links_cleaned_count: number;
  last_used_at: string | null;
  created_at: string;
}

/** Persisted reverse-alias routing mapping (`ra_<token>@ALIAS_DOMAIN` -> external contact). */
export interface ReverseAliasRecord {
  id: string;
  token: string;
  alias_id: string;
  recipient_email: string;
  recipient_name: string;
  created_at: string;
  last_used_at: string | null;
}

/** Joined lookup result pairing a reverse-alias with its owning alias record. */
export interface ReverseAliasWithAlias {
  reverseAlias: ReverseAliasRecord;
  alias: AliasRecord;
}

/**
 * Attachment descriptor matching Cloudflare Email Sending (`env.EMAIL.send()`).
 *
 * Uses `type` (not `contentType`), requires `disposition`, and expects `contentId`
 * without surrounding angle brackets per Cloudflare's SendEmail contract.
 */
export interface OutboundAttachment {
  filename: string;
  content: string | ArrayBuffer | ArrayBufferView;
  type: string;
  disposition: "attachment" | "inline";
  contentId?: string;
}

/** Payload accepted by `EmailSender.send()` and mapped cleanly to `env.EMAIL.send()`. */
export interface SendEmailPayload {
  from: string | { email: string; name: string };
  to: string | string[];
  replyTo?: string | { email: string; name: string };
  subject: string;
  text?: string;
  html?: string;
  attachments?: OutboundAttachment[];
  headers?: Record<string, string>;
}

/**
 * Abstraction over `env.EMAIL.send()` so email routing and bounce handlers can be
 * tested deterministically in `workerd` without external network delivery.
 */
export interface EmailSender {
  send(payload: SendEmailPayload): Promise<{ messageId: string }>;
}

/** Handler signature for Cloudflare Email Routing (`email()`) with optional test sender injection. */
export type EmailRouteHandler = (
  message: ForwardableEmailMessage,
  env: Env,
  ctx: ExecutionContext,
  sender?: EmailSender,
) => Promise<void>;

/** Handler signature for the `email-events` Queue consumer (`queue()`) with optional test sender injection. */
export type BounceQueueHandler = (
  batch: MessageBatch<CloudflareEmailEvent>,
  env: Env,
  ctx: ExecutionContext,
  sender?: EmailSender,
) => Promise<void>;

/** Event payload emitted by Cloudflare Email Sending onto the `email-events` Queue. */
export interface CloudflareEmailEvent {
  type: string;
  source?: {
    type?: string;
    zoneId?: string;
    domain?: string;
  };
  payload?: {
    eventId?: string;
    messageId?: string;
    sender?: string;
    recipient?: string;
    subject?: string;
    terminal?: boolean;
    delivery?: {
      status?: string;
      smtpStatusCode?: string;
      smtpEnhancedStatusCode?: string;
      smtpResponse?: string;
    };
    bounce?: {
      type?: "hard" | "soft" | string;
      classification?: string;
      reason?: string;
    };
  };
  metadata?: {
    eventTimestamp?: string;
  };
}

/** Parsed DKIM method evaluation entry extracted from `Authentication-Results`. */
export interface DkimAuthResult {
  result: string;
  domain: string | null;
  identity: string | null;
}

/** Structured authentication verdict derived from the topmost `mx.cloudflare.net` header. */
export interface AuthHeaderResult {
  trusted: boolean;
  authservId: string | null;
  spf: string;
  spfDomain: string | null;
  dkim: DkimAuthResult[];
  dmarc: string;
  dmarcDomain: string | null;
}

/** Validated runtime configuration parsed from `Env`. */
export interface AppConfig {
  aliasDomain: string;
  publicBaseUrl: string | null;
  defaultCatchAllMode: CatchAllMode;
  defaultTrackerStrippingMode: TrackerStrippingMode;
  aliasPrefixMode: AliasPrefixMode;
  maxParseBytes: number;
  ownerEmail: string;
  ownerDisplayName: string;
  ownerRedactNames: string[];
  adminApiKey: string;
  bitwardenApiKey: string;
  hmacSecret: string;
  allowRawForwardFallback: boolean;
}
