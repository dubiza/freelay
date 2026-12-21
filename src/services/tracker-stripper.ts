import type { TrackerStrippingMode, TrackerStripResultStats } from "../types";

/**
 * Self-contained 1x1 transparent GIF substituted for layout-bearing tracking pixels so
 * HTML table geometry stays intact without triggering any external HTTP request.
 */
export const TRANSPARENT_1X1_GIF_DATA_URI =
  "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

const MAX_UNWRAP_HOPS = 2;

const STATIC_SPACER_FILENAME_REGEX =
  /(?:^|\/)(?:spacer|blank|transparent|clear|shim|pixel-spacer|1x1)\.gif$/i;

const KNOWN_TRACKER_HOST_SUFFIXES = [
  "hs-analytics.net",
  "yesware.com",
  "mailtrack.io",
  "mailfoogae.appspot.com",
  "pixel.inbox.exacttarget.com",
  "pixel.monitor1.returnpath.net",
  "beacon.krxd.net",
  "bat.bing.com",
  "px.ads.linkedin.com",
  "analytics.twitter.com",
  "dripemail2.com",
  "braze.com",
  "appboy.com",
] as const;

const KNOWN_TRACKER_HOST_REGEXES = [
  /(?:^|\.)sidekickopen\d*\.com$/i,
  /^open\.s\d+\.exacttarget\.com$/i,
  /^open\.mkt\d+\.com$/i,
  /(?:^|\.)cmail\d+\.com$/i,
] as const;

const KNOWN_TRACKER_HOST_PATH_RULES: ReadonlyArray<{
  hostSuffix: string;
  pathPattern: RegExp;
}> = [
  { hostSuffix: "list-manage.com", pathPattern: /^\/track\/open\.php/i },
  { hostSuffix: "sendgrid.net", pathPattern: /^\/(?:wf\/open|mpss\/)/i },
  { hostSuffix: "rs6.net", pathPattern: /^\/on\.jsp/i },
  { hostSuffix: "chtah.com", pathPattern: /^\/a\//i },
  { hostSuffix: "awstrack.me", pathPattern: /^\/I0\//i },
  { hostSuffix: "hubspot.com", pathPattern: /^\/e[123]t\/o\//i },
  { hostSuffix: "mixpanel.com", pathPattern: /^\/track(?:\/|$)/i },
  { hostSuffix: "google-analytics.com", pathPattern: /^\/(?:r\/)?collect(?:\/|$)/i },
  { hostSuffix: "klaviyomail.com", pathPattern: /^\/f\/o(?:\/|$)/i },
  { hostSuffix: "pstmrk.it", pathPattern: /^\/t\/o(?:\/|$)/i },
  { hostSuffix: "postmarkapp.com", pathPattern: /^\/t\/o(?:\/|$)/i },
  { hostSuffix: "intercom-mail.com", pathPattern: /^\/via\/o(?:\/|$)/i },
  { hostSuffix: "sibmail.com", pathPattern: /^\/tr\/op\//i },
  { hostSuffix: "sendinblue.com", pathPattern: /^\/tr\/op\//i },
  { hostSuffix: "brevo.com", pathPattern: /^\/tr\/op\//i },
  { hostSuffix: "customeriomail.com", pathPattern: /^\/e\/o\//i },
  { hostSuffix: "activehosted.com", pathPattern: /^\/lt\.php/i },
  { hostSuffix: "sparkpostmail.com", pathPattern: /^\/q\//i },
  { hostSuffix: "mailgun.org", pathPattern: /^\/o\//i },
  { hostSuffix: "campaign.adobe.com", pathPattern: /^\/r\//i },
  { hostSuffix: "facebook.com", pathPattern: /^\/tr(?:\/|$)/i },
  { hostSuffix: "t.co", pathPattern: /^\/i\/adsct(?:\/|$)/i },
];

// CNAME-aliased ESPs keep their distinctive URL path shapes even on custom sender domains.
const CNAME_OPEN_PIXEL_PATH_PATTERNS = [
  /^\/wf\/open(?:\/|$)/i,
  /^\/track\/open\.php(?:\/|$)/i,
  /^\/e[123]t\/o\//i,
  /^\/I0\/01/i,
  /^\/o\/eJw[A-Za-z0-9_-]{8,}/,
  /^\/tr\/op\//i,
  /^\/via\/o\//i,
  /^\/e\/o\//i,
  /^\/f\/o\/[A-Za-z0-9_-]{16,}/,
  /^\/q\/[A-Za-z0-9_-]{20,}/,
] as const;

const TRACKING_PATH_KEYWORD_REGEX =
  /(?:^|\/)(?:open|opens|track|tracking|pixel|beacon|trk|imp|impression|collect|stat|stats|log|read|receipt)(?:\.(?:gif|png|php|aspx|jsp|ashx|cgi))?(?:\/|$)/i;

const TRACKING_QUERY_KEYS = new Set([
  "uid",
  "eid",
  "mid",
  "cid",
  "upn",
  "recipient",
  "subscriber",
  "tracking_id",
  "muid",
  "c_id",
  "open",
  "tk",
  "email_id",
  "campaign_id",
  "message_id",
]);

const DYNAMIC_NON_IMAGE_EXT_REGEX = /\.(?:php|aspx?|jsp|ashx|cgi)$/i;
const IMAGE_EXT_REGEX = /\.(?:png|jpe?g|gif|webp|avif|svg|ico)$/i;
const STATIC_CSS_ASSET_EXT_REGEX = /\.(?:png|jpe?g|webp|avif|gif|svg|woff2?|ttf|otf|eot)$/i;

// Unambiguous analytics, ad-click, and CRM recipient tracking parameters safe to strip globally.
const STRIPPABLE_EXACT_QUERY_PARAMS = new Set([
  "_ga",
  "_gl",
  "_hsenc",
  "_hsmi",
  "hsctatracking",
  "hsa_acc",
  "hsa_cam",
  "hsa_grp",
  "hsa_ad",
  "hsa_src",
  "hsa_tgt",
  "hsa_kw",
  "hsa_mt",
  "hsa_net",
  "hsa_ver",
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "msclkid",
  "yclid",
  "twclid",
  "ttclid",
  "li_fat_id",
  "rb_clickid",
  "igshid",
  "mc_cid",
  "mc_eid",
  "mkt_tok",
  "vero_id",
  "oly_enc_id",
  "oly_anon_id",
  "__s",
  "s_cid",
  "trk",
  "trkemail",
  "elqtrackid",
  "elqtrack",
  "icid",
  "wickedid",
  "pk_campaign",
  "pk_kwd",
  "pk_source",
  "pk_medium",
  "pk_content",
  "mtm_campaign",
  "mtm_kwd",
  "mtm_source",
  "mtm_medium",
  "mtm_content",
]);

const AUTH_PARAM_KEYS = new Set([
  "token",
  "code",
  "state",
  "sig",
  "signature",
  "nonce",
  "auth",
  "key",
  "verify",
  "reset",
  "password",
  "redirect_uri",
  "continue",
  "next",
]);

const CSS_URL_REGEX = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;
const CSS_IMPORT_REGEX = /@import\s+(?:url\(\s*(['"]?)([^'")]+)\1\s*\)|(['"])([^'"]+)\3)[^;]*;?/gi;
const PLAIN_TEXT_URL_REGEX = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
const TRAILING_PUNCTUATION_REGEX = /[.,;:!?'"\])]$/;

interface ElementVisualContext {
  width: number | null;
  height: number | null;
  isTiny: boolean;
  isHidden: boolean;
}

interface CleanUrlResult {
  url: string;
  changed: boolean;
  paramsStripped: number;
  redirectUnwrapped: boolean;
}

/**
 * Decodes common HTML entities returned verbatim by `HTMLRewriter.Element.getAttribute()`.
 *
 * `lol-html` streams raw attribute values without unescaping entities, so `&amp;` would
 * otherwise appear as parameter key `amp;utm_source` during `URL` parsing.
 */
function decodeHtmlEntities(value: string): string {
  if (!value.includes("&")) {
    return value;
  }
  return value
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#(?:39|x27);/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : _m;
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : _m;
    });
}

/**
 * Checks whether a hostname equals or is a subdomain of `suffix`.
 */
function hostMatchesSuffix(hostname: string, suffix: string): boolean {
  return hostname === suffix || hostname.endsWith(`.${suffix}`);
}

/**
 * Parses an HTTP/HTTPS URL safely, returning `null` for non-network schemes (`cid:`, `data:`,
 * `mailto:`, `tel:`, anchors) or malformed strings so callers fail-open without throwing.
 */
function parseHttpUrl(rawUrl: string): URL | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || /^(?:cid|data|mailto|tel|javascript|#)/i.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Detects high-entropy opaque tracking tokens in a URL path segment or query value.
 */
function looksLikeHighEntropyToken(value: string): boolean {
  const cleaned = value.trim();
  if (cleaned.length < 24) {
    return false;
  }
  if (/^[a-f0-9]{32,}$/i.test(cleaned)) {
    return true;
  }
  if (/^[A-Za-z0-9+/_=-]{24,}$/.test(cleaned)) {
    let classes = 0;
    if (/[a-z]/.test(cleaned)) classes += 1;
    if (/[A-Z]/.test(cleaned)) classes += 1;
    if (/[0-9]/.test(cleaned)) classes += 1;
    if (classes >= 3) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether any path segment or query value carries a high-entropy token.
 */
function hasHighEntropyToken(parsed: URL): boolean {
  const segments = parsed.pathname.split("/").filter(Boolean);
  for (const segment of segments) {
    // Strip common extensions so long hashed CDN image names aren't blindly confused unless dynamic.
    const dotIdx = segment.lastIndexOf(".");
    const stem = dotIdx > 0 ? segment.slice(0, dotIdx) : segment;
    if (looksLikeHighEntropyToken(stem)) {
      return true;
    }
  }
  for (const value of parsed.searchParams.values()) {
    if (looksLikeHighEntropyToken(value)) {
      return true;
    }
  }
  return false;
}

/**
 * Layer 1: Matches high-confidence ESP open-tracking domains and CNAME-resilient path patterns.
 */
function matchesKnownTrackerSignature(parsed: URL): boolean {
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname;

  if (KNOWN_TRACKER_HOST_SUFFIXES.some((suffix) => hostMatchesSuffix(host, suffix))) {
    return true;
  }
  if (KNOWN_TRACKER_HOST_REGEXES.some((re) => re.test(host))) {
    return true;
  }
  for (const rule of KNOWN_TRACKER_HOST_PATH_RULES) {
    if (hostMatchesSuffix(host, rule.hostSuffix) && rule.pathPattern.test(path)) {
      return true;
    }
  }
  if (CNAME_OPEN_PIXEL_PATH_PATTERNS.some((re) => re.test(path))) {
    return true;
  }
  if (/^\/on\.jsp$/i.test(path) && parsed.search.length > 1) {
    return true;
  }
  return false;
}

/**
 * Checks whether a parsed URL carries suspicious tracking path, query, or endpoint signals.
 */
function hasSuspiciousTrackingUrlSignal(parsed: URL): boolean {
  if (TRACKING_PATH_KEYWORD_REGEX.test(parsed.pathname)) {
    return true;
  }
  for (const key of parsed.searchParams.keys()) {
    if (TRACKING_QUERY_KEYS.has(key.toLowerCase())) {
      return true;
    }
  }
  if (hasHighEntropyToken(parsed)) {
    return true;
  }
  if (parsed.search.length > 1) {
    if (DYNAMIC_NON_IMAGE_EXT_REGEX.test(parsed.pathname)) {
      return true;
    }
    if (!IMAGE_EXT_REGEX.test(parsed.pathname)) {
      return true;
    }
  }
  return false;
}

/**
 * Parses an HTML numeric dimension attribute (e.g. `"1"`, `"1px"`, `"0"`).
 */
function parsePixelDimension(raw: string | null): number | null {
  if (!raw) {
    return null;
  }
  const match = /^\s*(\d+(?:\.\d+)?)\s*(?:px)?\s*$/i.exec(raw);
  if (!match) {
    return null;
  }
  const value = Number.parseFloat(match[1]);
  return Number.isFinite(value) ? value : null;
}

/**
 * Extracts CSS dimension and visibility signals from an element's HTML attributes and inline style.
 */
function inspectVisualContext(element: Element): ElementVisualContext {
  const attrWidth = parsePixelDimension(element.getAttribute("width"));
  const attrHeight = parsePixelDimension(element.getAttribute("height"));
  const styleAttr = element.getAttribute("style") ?? "";

  let cssWidth: number | null = null;
  let cssHeight: number | null = null;
  let isHidden = false;

  if (styleAttr) {
    for (const declaration of styleAttr.split(";")) {
      const colonIdx = declaration.indexOf(":");
      if (colonIdx <= 0) {
        continue;
      }
      const prop = declaration.slice(0, colonIdx).trim().toLowerCase();
      const val = declaration
        .slice(colonIdx + 1)
        .replace(/!important/i, "")
        .trim()
        .toLowerCase();

      if (prop === "display" && val === "none") {
        isHidden = true;
      } else if (prop === "visibility" && val === "hidden") {
        isHidden = true;
      } else if (prop === "opacity" && (val === "0" || val === "0.0")) {
        isHidden = true;
      } else if (prop === "max-height" && (val === "0" || val === "0px")) {
        isHidden = true;
      } else if (prop === "width") {
        const parsed = parsePixelDimension(val);
        if (parsed !== null) {
          cssWidth = parsed;
          if (parsed === 0) isHidden = true;
        }
      } else if (prop === "height") {
        const parsed = parsePixelDimension(val);
        if (parsed !== null) {
          cssHeight = parsed;
          if (parsed === 0) isHidden = true;
        }
      } else if (prop === "max-width" && (val === "0" || val === "0px")) {
        isHidden = true;
      }
    }
  }

  const width = cssWidth ?? attrWidth;
  const height = cssHeight ?? attrHeight;
  const isTiny =
    (width !== null && width <= 1) || (height !== null && height <= 1);

  return { width, height, isTiny, isHidden };
}

/**
 * Identifies whether an `<img>` URL is a spy tracking pixel using the 3-layer defense:
 * allowlist (`cid:`, `data:`, static spacer GIFs) -> Layer 1 ESP/CNAME signatures ->
 * Layer 2 visual/DOM + URL-entropy heuristics.
 */
function isTrackingImageUrl(
  rawUrl: string,
  visual: ElementVisualContext,
): boolean {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) {
    return false;
  }

  // Layer 1 always wins, even for unsized or visibly dimensioned ESP beacons.
  if (matchesKnownTrackerSignature(parsed)) {
    return true;
  }

  // Layer 3: protect static layout spacer GIFs that carry no query string or high-entropy path segment.
  if (
    STATIC_SPACER_FILENAME_REGEX.test(parsed.pathname) &&
    parsed.search.length === 0 &&
    !hasHighEntropyToken(parsed)
  ) {
    return false;
  }

  // Layer 3: never strip clearly visible content images unless Layer 1 flagged them above.
  if (
    !visual.isHidden &&
    visual.width !== null &&
    visual.height !== null &&
    visual.width > 3 &&
    visual.height > 3
  ) {
    return false;
  }

  // Layer 2: require both a visual/DOM signal and a tracking URL signal to avoid false positives.
  return (visual.isTiny || visual.isHidden) && hasSuspiciousTrackingUrlSignal(parsed);
}

/**
 * Classifies CSS `url(...)`, legacy HTML `background="..."`, and external stylesheet URLs.
 *
 * Intentionally conservative on standard static image/font extensions so hero backgrounds
 * and brand webfonts are preserved unless they match a known tracker signature or carry
 * explicit tracking parameters / high-entropy tokens.
 */
function isTrackingCssUrl(rawUrl: string): boolean {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) {
    return false;
  }

  if (matchesKnownTrackerSignature(parsed)) {
    return true;
  }

  if (
    STATIC_SPACER_FILENAME_REGEX.test(parsed.pathname) &&
    parsed.search.length === 0 &&
    !hasHighEntropyToken(parsed)
  ) {
    return false;
  }

  const isStaticAsset = STATIC_CSS_ASSET_EXT_REGEX.test(parsed.pathname);
  if (isStaticAsset && parsed.search.length === 0) {
    return false;
  }

  return hasSuspiciousTrackingUrlSignal(parsed);
}

/**
 * Rewrites tracker `url(...)` references inside a CSS declaration block to `none`.
 */
function rewriteCssUrls(
  css: string,
  onStripped: () => void,
  stripImports = false,
): string {
  let output = css;
  if (stripImports) {
    output = output.replace(CSS_IMPORT_REGEX, (match, _q1, url1, _q2, url2) => {
      const candidate = String(url1 ?? url2 ?? "").trim();
      if (isTrackingCssUrl(candidate)) {
        onStripped();
        return "";
      }
      return match;
    });
  }

  output = output.replace(CSS_URL_REGEX, (match, _quote, urlValue) => {
    const candidate = String(urlValue ?? "").trim();
    if (isTrackingCssUrl(candidate)) {
      onStripped();
      return "none";
    }
    return match;
  });

  return output;
}

/**
 * Decodes Proofpoint URL Defense v2 encoded URLs (`-` -> `%`, `_` -> `/`).
 */
function decodeProofpointV2(encoded: string): string | null {
  try {
    const converted = encoded.replace(/-/g, "%").replace(/_/g, "/");
    return decodeURIComponent(converted);
  } catch {
    return null;
  }
}

/**
 * Extracts a literal destination URL from known offline-unwrappable redirect wrappers.
 *
 * Strictly zero network calls: never follows opaque click-trackers via `fetch()`, which would
 * trigger the tracker on delivery, consume one-time login links, and create SSRF risk.
 */
function unwrapStaticRedirectOnce(parsed: URL): string | null {
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();

  // Google outbound redirector: https://www.google.com/url?q=https://...
  if ((host === "google.com" || host === "www.google.com") && path === "/url") {
    return parsed.searchParams.get("q") ?? parsed.searchParams.get("url");
  }

  // Microsoft Defender / Outlook SafeLinks
  if (host.endsWith(".safelinks.protection.outlook.com")) {
    return parsed.searchParams.get("url");
  }

  // Facebook & Instagram outbound link shims
  if (
    ((host === "l.facebook.com" || host === "lm.facebook.com") && path === "/l.php") ||
    host === "l.instagram.com"
  ) {
    return parsed.searchParams.get("u");
  }

  // Proofpoint URL Defense v2
  if (host === "urldefense.proofpoint.com" && path === "/v2/url") {
    const encoded = parsed.searchParams.get("u");
    return encoded ? decodeProofpointV2(encoded) : null;
  }

  // Proofpoint URL Defense v3: https://urldefense.com/v3/__https://example.com/...__;...
  if (host === "urldefense.com" && path.startsWith("/v3/__")) {
    const rest = parsed.href.slice(parsed.href.indexOf("/v3/__") + 6);
    const endIdx = rest.indexOf("__;");
    if (endIdx > 0) {
      return rest.slice(0, endIdx);
    }
  }

  return null;
}

/**
 * Checks whether a query parameter name belongs to the curated unambiguous tracking-param list.
 */
function isStrippableTrackingParam(key: string): boolean {
  const lower = key.toLowerCase();
  if (AUTH_PARAM_KEYS.has(lower)) {
    return false;
  }
  if (lower.startsWith("utm_")) {
    return true;
  }
  return STRIPPABLE_EXACT_QUERY_PARAMS.has(lower);
}

/**
 * Unwraps known static redirect wrappers (offline only) and removes tracking query parameters
 * while preserving fragments, non-tracking parameters, and auth/session links.
 */
export function cleanTrackingUrl(rawUrl: string): CleanUrlResult {
  const initialParsed = parseHttpUrl(rawUrl);
  if (!initialParsed) {
    return {
      url: rawUrl,
      changed: false,
      paramsStripped: 0,
      redirectUnwrapped: false,
    };
  }

  let current = initialParsed;
  let redirectUnwrapped = false;

  for (let hop = 0; hop < MAX_UNWRAP_HOPS; hop += 1) {
    const candidate = unwrapStaticRedirectOnce(current);
    if (!candidate) {
      break;
    }
    const nextParsed = parseHttpUrl(candidate);
    if (!nextParsed) {
      break;
    }
    current = nextParsed;
    redirectUnwrapped = true;
  }

  let paramsStripped = 0;
  const keysToDelete: string[] = [];
  for (const key of current.searchParams.keys()) {
    if (isStrippableTrackingParam(key)) {
      keysToDelete.push(key);
    }
  }
  for (const key of keysToDelete) {
    // Delete by exact key name; count each removed occurrence accurately.
    const count = current.searchParams.getAll(key).length;
    if (count > 0) {
      current.searchParams.delete(key);
      paramsStripped += count;
    }
  }

  const changed = redirectUnwrapped || paramsStripped > 0;
  return {
    url: changed ? current.toString() : rawUrl,
    changed,
    paramsStripped,
    redirectUnwrapped,
  };
}

/**
 * Cleans HTTP(S) URLs embedded in plain-text email bodies while preserving surrounding
 * sentence punctuation (e.g. `(see https://example.com/?utm_source=x).`).
 */
function cleanPlainTextUrls(
  text: string,
  stats: TrackerStripResultStats,
): string {
  return text.replace(PLAIN_TEXT_URL_REGEX, (match) => {
    let urlPart = match;
    let suffix = "";
    while (urlPart.length > 0 && TRAILING_PUNCTUATION_REGEX.test(urlPart)) {
      const last = urlPart[urlPart.length - 1];
      // Preserve balanced closing parentheses inside Wikipedia-style URLs.
      if (last === ")") {
        const openCount = (urlPart.match(/\(/g) ?? []).length;
        const closeCount = (urlPart.match(/\)/g) ?? []).length;
        if (closeCount <= openCount) {
          break;
        }
      }
      suffix = last + suffix;
      urlPart = urlPart.slice(0, -1);
    }

    const cleaned = cleanTrackingUrl(urlPart);
    if (!cleaned.changed) {
      return match;
    }
    stats.paramsStripped += cleaned.paramsStripped;
    if (cleaned.redirectUnwrapped) {
      stats.redirectsUnwrapped += 1;
    }
    stats.linksCleaned += 1;
    return `${cleaned.url}${suffix}`;
  });
}

/**
 * Extracts URL candidates from an HTML `srcset` attribute value.
 */
function extractSrcsetUrls(srcset: string): string[] {
  return srcset
    .split(",")
    .map((entry) => entry.trim().split(/\s+/)[0] ?? "")
    .filter(Boolean);
}

/**
 * Streaming `HTMLRewriter` handler for `<style>` blocks.
 *
 * `HTMLRewriter` delivers text nodes in arbitrary chunks, so we buffer chunks until
 * `lastInTextNode` is true before rewriting CSS `url(...)` / `@import` rules. Replacing
 * with `{ html: true }` prevents CSS combinators like `table > tr` from being escaped to `&gt;`.
 */
class StyleElementHandler implements HTMLRewriterElementContentHandlers {
  private buffer = "";

  constructor(private readonly onStripped: () => void) {}

  text(chunk: Text): void {
    this.buffer += chunk.text;
    if (chunk.lastInTextNode) {
      const transformed = rewriteCssUrls(this.buffer, this.onStripped, true).replace(
        /<\/style/gi,
        "<\\/style",
      );
      chunk.replace(transformed, { html: true });
      this.buffer = "";
    } else {
      chunk.remove();
    }
  }
}

/**
 * Strips spy tracking pixels, CSS beacons, external tracking stylesheets, and (in `full` mode)
 * UTM/ad/CRM link parameters and known offline static redirect wrappers from an inbound email.
 *
 * Uses Cloudflare Workers' native Rust-backed `HTMLRewriter` to avoid fragile HTML regexes
 * and ReDoS risks. Makes zero outbound HTTP requests.
 */
export async function stripEmailTrackers(input: {
  html?: string;
  text?: string;
  mode: TrackerStrippingMode;
}): Promise<{
  html?: string;
  text?: string;
  stats: TrackerStripResultStats;
}> {
  const stats: TrackerStripResultStats = {
    pixelsStripped: 0,
    paramsStripped: 0,
    redirectsUnwrapped: 0,
    linksCleaned: 0,
  };

  if (input.mode === "disabled") {
    return { html: input.html, text: input.text, stats };
  }

  const stripLinks = input.mode === "full";
  let cleanedHtml = input.html;
  let cleanedText = input.text;

  if (cleanedHtml && cleanedHtml.length > 0) {
    const onPixelStripped = () => {
      stats.pixelsStripped += 1;
    };

    const rewriter = new HTMLRewriter()
      .on("img", {
        element(element) {
          const visual = inspectVisualContext(element);
          const rawSrc = element.getAttribute("src") ?? "";
          const rawSrcset = element.getAttribute("srcset") ?? "";
          const src = decodeHtmlEntities(rawSrc);
          const srcsetUrls = rawSrcset
            ? extractSrcsetUrls(decodeHtmlEntities(rawSrcset))
            : [];

          const isTracker =
            (src.length > 0 && isTrackingImageUrl(src, visual)) ||
            srcsetUrls.some((u) => isTrackingImageUrl(u, visual));

          if (!isTracker) {
            return;
          }

          stats.pixelsStripped += 1;
          const isZeroOrHidden =
            visual.isHidden || visual.width === 0 || visual.height === 0;
          const hasNoExplicitSize =
            visual.width === null && visual.height === null;

          if (isZeroOrHidden || hasNoExplicitSize) {
            element.remove();
            return;
          }

          // Preserve layout-bearing 1x1 table spacers with an inline transparent GIF.
          element.setAttribute("src", TRANSPARENT_1X1_GIF_DATA_URI);
          if (rawSrcset) {
            element.removeAttribute("srcset");
          }
        },
      })
      .on(
        "body[background], table[background], td[background], th[background], tr[background]",
        {
          element(element) {
            const rawBg = element.getAttribute("background");
            if (rawBg && isTrackingCssUrl(decodeHtmlEntities(rawBg))) {
              element.removeAttribute("background");
              stats.pixelsStripped += 1;
            }
          },
        },
      )
      .on("[style]", {
        element(element) {
          const rawStyle = element.getAttribute("style");
          if (!rawStyle || !/url\s*\(/i.test(rawStyle)) {
            return;
          }
          let modified = false;
          const updated = rewriteCssUrls(decodeHtmlEntities(rawStyle), () => {
            modified = true;
            stats.pixelsStripped += 1;
          });
          if (modified) {
            element.setAttribute("style", updated);
          }
        },
      })
      .on("style", new StyleElementHandler(onPixelStripped))
      .on('link[rel~="stylesheet"]', {
        element(element) {
          const rawHref = element.getAttribute("href");
          if (rawHref && isTrackingCssUrl(decodeHtmlEntities(rawHref))) {
            element.remove();
            stats.pixelsStripped += 1;
          }
        },
      });

    if (stripLinks) {
      rewriter.on("a[href]", {
        element(element) {
          const rawHref = element.getAttribute("href");
          if (!rawHref) {
            return;
          }
          const result = cleanTrackingUrl(decodeHtmlEntities(rawHref));
          if (!result.changed) {
            return;
          }
          // `lol-html` writes attribute values verbatim, so re-escape `&` and `"` for valid HTML.
          element.setAttribute(
            "href",
            result.url.replace(/&/g, "&amp;").replace(/"/g, "&quot;"),
          );
          stats.paramsStripped += result.paramsStripped;
          if (result.redirectUnwrapped) {
            stats.redirectsUnwrapped += 1;
          }
          stats.linksCleaned += 1;
        },
      });
    }

    cleanedHtml = await rewriter
      .transform(
        new Response(cleanedHtml, {
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
      )
      .text();
  }

  if (stripLinks && cleanedText && cleanedText.length > 0) {
    cleanedText = cleanPlainTextUrls(cleanedText, stats);
  }

  return {
    html: cleanedHtml,
    text: cleanedText,
    stats,
  };
}
