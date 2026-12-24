/** The protected resource (`aud` of the access token) that the desktop application requests with `resource=`. */
export const RESOURCE_ID = 'urn:partnerit:api'

export const ROLES = ['admin', 'manager', 'operator'] as const
export type Role = (typeof ROLES)[number]

/** Scopes the desktop application asks for; `offline_access` is what yields a refresh token. */
export const SCOPES = ['openid', 'offline_access']

/** Ticket (access token) lifetime: default and the allowed range, in seconds. */
export const DEFAULT_TICKET_SECONDS = 24 * 3600
export const MIN_TICKET_SECONDS = 60
export const MAX_TICKET_SECONDS = 30 * 24 * 3600

/**
 * How long a rotated refresh token may be presented again and get the same response (seconds).
 * Reason: a client that crashes between receiving a new refresh token and storing it retries with the old one after a
 * restart, and must not lose its session; a replay later than this is treated as theft and revokes the whole family.
 * Overridable with REFRESH_REUSE_SECONDS (the end-to-end test shortens it).
 */
export const DEFAULT_REFRESH_REUSE_SECONDS = 60

/** Refresh token lifetime (seconds): the longest a device may stay offline before a new interactive login is needed. */
export const REFRESH_TOKEN_SECONDS = 90 * 24 * 3600

/** A registration that never completes a login is removed after this long; at most this many may wait at once. */
export const PENDING_DEVICE_TTL_SECONDS = 3600
export const MAX_PENDING_DEVICES = 500
/** Unfinished registrations one client address may hold; the global cap above is then not reachable from a single address. */
export const MAX_PENDING_DEVICES_PER_ADDRESS = 20

/** The invitation link of a new or reset account stays valid this long (seconds). */
export const INVITATION_SECONDS = 72 * 3600

export const MIN_PASSWORD_LENGTH = 12

/** Name of the request header that carries the client address to the rate limiter (set by server/api/auth/[...all].ts). */
export const CLIENT_IP_HEADER = 'x-partnerit-client-ip'

/**
 * The tree of workspaces as the server holds it. The application lets a person make 500 workspaces in 8 levels; the server
 * stores what several people made, so the bounds are wider and exist to keep the work of reading proportional to the data:
 * at most this many workspaces and as many tombstones (more are not stored), and a chain of parents of at most this many
 * workspaces, deleted ones included, at the entrance and at reading (an edge that would make it longer is not used).
 */
export const MAX_WORKSPACE_ROWS = 5000
/** What one user may add to the shared workspaces: the application allows 500 per person. */
export const MAX_WORKSPACES_PER_USER = 500
export const MAX_WORKSPACE_CHAIN = 64

/** Streams the synchronisation intake accepts (an allow list); each is numbered per device by the client. */
export const SYNC_STREAMS = ['audit', 'beads', 'incidents', 'kb', 'registry'] as const
export type SyncStream = (typeof SYNC_STREAMS)[number]

/** The most a request to /api/auth/* may carry: logins, token requests and the like are a few kilobytes. Checked before the body is read. */
export const AUTH_MAX_BODY_BYTES = 64 * 1024

/** Limits of POST /api/sync/batch. The request size is enforced while the body is read. */
export const SYNC_MAX_ITEMS_PER_BATCH = 500
export const SYNC_MAX_ITEM_BYTES = 256 * 1024
export const SYNC_MAX_REQUEST_BYTES = 4 * 1024 * 1024
/** How long the rest of a too large request is read and discarded after the 413 answer, so the client can read the answer. */
export const SYNC_TOO_LARGE_DRAIN_MS = 1500
/** Requests per device per window on the intake and state routes; above it the answer is 429 with Retry-After. */
export const SYNC_RATE_LIMIT_REQUESTS = 240
export const SYNC_RATE_LIMIT_WINDOW_SECONDS = 60

/** Token and authorization requests of one client address: so many until there is none for the window (server/lib/auth.ts). */
export const OAUTH_RATE_LIMIT_REQUESTS = 300
export const OAUTH_RATE_LIMIT_WINDOW_SECONDS = 10
/** Read side: default and largest page. */
export const SYNC_DEFAULT_PAGE = 100
export const SYNC_MAX_PAGE = 500

/**
 * Single sign-on by delegation (server/lib/delegation.ts): a signed-in core asks for a one-time code for another core of
 * the same user. The code lives one minute; the short session the grant needs lives twice as long.
 */
export const DELEGATION_CODE_SECONDS = 60
export const DELEGATION_SESSION_SECONDS = 120
/**
 * The delegating core's ticket must be at most this old (`iat`): a ticket alone must not turn into a 90-day refresh family
 * of another core, so the core renews it first, which needs its refresh token. Overridable with
 * DELEGATION_MAX_TICKET_AGE_SECONDS (the end-to-end test shortens it).
 */
export const DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS = 120
/** Requests to the delegation endpoint per delegating core: a short and a daily limit, in addition to the limit per address. */
export const DELEGATION_MAX_PER_MINUTE = 10
export const DELEGATION_MAX_PER_DAY = 100

/** Requests a core may make a minute to retire the copies of its refresh token (server/lib/retire-tokens.ts). */
export const RETIRE_MAX_PER_MINUTE = 10

/**
 * The window's signature on a delegation (server/lib/window-keys.ts): how old the signed time may be, and how far ahead
 * of the server's clock it may be.
 */
export const WINDOW_SIGNATURE_MAX_AGE_SECONDS = 60
export const WINDOW_SIGNATURE_MAX_SKEW_SECONDS = 30
