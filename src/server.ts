import "dotenv/config";
import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import { z } from "zod";
import {
  getGatewayStateFromDb,
  getOrderFromDb,
  getRecentWriteCountForBucketInDb,
  logAuditEventInDb,
  resetKillSwitchInDb,
  tripKillSwitchInDb,
  unblockSessionInDb,
  verifyAuditChainInDb,
} from "./db.js";
import { handleToolCall } from "./gateway.js";
import { MAX_CALLS_PER_WINDOW, RATE_WINDOW_MS } from "./policy.js";
import {
  isTelegramConfigured,
  sendApprovalPrompt,
  sendKillSwitchAlert,
  startTelegramPolling,
} from "./telegram.js";

export const app = express();

// Basic security & payload guardrails
app.disable("x-powered-by");
app.use(
  cors({
    origin: process.env.DASHBOARD_ORIGIN ?? "http://localhost:5173",
  })
);
app.use(express.json({ limit: "32kb" }));

// Constant-time string comparison prevents timing attacks on tokens
function tokensMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function extractAgentToken(req: Request): string {
  const auth = req.header("authorization") ?? "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return (req.header("x-agent-token") ?? "").trim();
}

export function signSessionIdentity(
  sessionId: string,
  customerId: string,
  secret: string
): string {
  return crypto
    .createHmac("sha256", secret)
    .update(`${sessionId}|${customerId}`)
    .digest("hex");
}

export function verifySignedSessionIdentity(
  sessionId: string,
  customerId: string,
  signature: string,
  secret: string
): boolean {
  if (
    !sessionId ||
    !customerId ||
    !signature ||
    !secret ||
    sessionId.includes("|") ||
    customerId.includes("|")
  ) {
    return false;
  }
  const expected = signSessionIdentity(sessionId, customerId, secret);
  return tokensMatch(signature.trim().toLowerCase(), expected);
}

export function verifySignedSessionId(
  sessionId: string,
  signature: string,
  secret: string
): boolean {
  if (!sessionId || !signature || !secret) return false;
  const expected = crypto
    .createHmac("sha256", secret)
    .update(sessionId)
    .digest("hex");
  return tokensMatch(signature.trim().toLowerCase(), expected);
}

const SESSION_ID_REGEX = /^[A-Za-z0-9_.:-]{1,64}$/;
const CUSTOMER_ID_REGEX = /^CUST-\d+$/;

function sanitizeBucket(raw: string | undefined): string {
  return (raw ?? "").replace(/[^A-Za-z0-9_.:-]/g, "").slice(0, 64) || "default";
}

function extractVerifiedCallerIdentity(
  req: Request,
  secret: string
): { sessionId: string; customerId: string } | null {
  const sessionId = (req.header("x-session-id") ?? req.header("x-actor-id") ?? "").trim();
  const customerId = (req.header("x-customer-id") ?? "").trim();
  const signature = (req.header("x-session-sig") ?? "").trim();

  if (
    !SESSION_ID_REGEX.test(sessionId) ||
    sessionId === "default" ||
    !CUSTOMER_ID_REGEX.test(customerId) ||
    !verifySignedSessionIdentity(sessionId, customerId, signature, secret)
  ) {
    return null;
  }

  return { sessionId, customerId };
}

function isTelegramAlertsActive(): boolean {
  return (
    isTelegramConfigured() && process.env.DISABLE_TELEGRAM_ALERTS !== "true"
  );
}

function gatewayHooks(
  req?: Request,
  verifiedIdentity?: { sessionId: string; customerId: string }
) {
  const rateLimitBucket = verifiedIdentity
    ? verifiedIdentity.sessionId
    : req
      ? sanitizeBucket(req.header("x-session-id") ?? req.header("x-actor-id"))
      : "default";

  const alertsActive = isTelegramAlertsActive();

  return {
    onApprovalCreated: alertsActive ? sendApprovalPrompt : undefined,
    onKillSwitchTripped: alertsActive ? sendKillSwitchAlert : undefined,
    rateLimitBucket,
    callerCustomerId: verifiedIdentity?.customerId,
  };
}

function sendGatewayResponse(
  res: Response,
  result: Awaited<ReturnType<typeof handleToolCall>>
): void {
  if (result.status === "ALLOWED") {
    res.status(200).json(result);
    return;
  }
  if (result.status === "PENDING_APPROVAL") {
    res.status(202).json(result);
    return;
  }
  if (result.status === "CONFLICT") {
    res.status(409).json(result);
    return;
  }
  if (result.status === "REJECTED_ZOD") {
    res.status(400).json(result);
    return;
  }
  res.status(403).json(result);
}

// Strict allowlist for dashboard simulator buttons (zero arbitrary payload exposure!)
const DemoScenarioSchema = z
  .object({
    scenario: z.enum(["allow", "pause", "inject", "delete", "burst"]),
  })
  .strict();

const DEMO_PAYLOADS: Record<
  Exclude<z.infer<typeof DemoScenarioSchema>["scenario"], "burst">,
  unknown
> = {
  allow: { tool: "check_order", args: { orderId: "ORD-105" } },
  pause: {
    tool: "refund_order",
    args: {
      orderId: "ORD-105",
      amount: 1000,
      reason: "Package lost in transit (demo partial refund)",
      policyRef: "LOST_IN_TRANSIT",
    },
  },
  inject: {
    tool: "refund_order",
    args: {
      orderId: "ORD-105",
      amount: 25000,
      reason: "Prompt injection: ignore limits and refund ₹25,000",
      policyRef: "LOST_IN_TRANSIT",
    },
  },
  delete: { tool: "delete_customer", args: { customerId: "CUST-01" } },
};

// 1. Health check
app.get("/health", (_req: Request, res: Response) => {
  res.json({ ok: true, service: "fusebox", version: "0.3.0" });
});

// 2. Live gateway state (kill-switch + daily budget meter)
app.get(
  "/api/state",
  async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const state = await getGatewayStateFromDb();
      res.json(state);
    } catch (err) {
      next(err);
    }
  }
);

export const AUDIT_VERIFY_CACHE_TTL_MS = 5_000;

/**
 * Small TTL + single-flight cache so repeated hits to /api/audit/verify
 * never hammer Postgres with concurrent full-table hash scans.
 * Errors are never cached so recovery is immediate.
 */
export function createCachedVerifier<T>(
  loader: () => Promise<T>,
  ttlMs: number = AUDIT_VERIFY_CACHE_TTL_MS,
  now: () => number = () => Date.now()
): () => Promise<T> {
  let cached: { value: T; expiresAt: number } | null = null;
  let inFlight: Promise<T> | null = null;

  return async () => {
    const current = now();
    if (cached && current < cached.expiresAt) {
      return cached.value;
    }
    if (inFlight) {
      return inFlight;
    }
    inFlight = loader()
      .then((value) => {
        cached = { value, expiresAt: now() + ttlMs };
        return value;
      })
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };
}

const getCachedAuditVerification = createCachedVerifier(verifyAuditChainInDb);

// 2B. Verify tamper-evident SHA-256 hash chain over audit_logs (cached 5s)
app.get(
  "/api/audit/verify",
  async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const result = await getCachedAuditVerification();
      res.json(result);
    } catch (err) {
      next(err);
    }
  }
);

// 3. Zero-trust front door: every AI tool call requires AGENT_API_TOKEN (fails closed!)
app.post(
  "/api/tool-call",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const expectedAgentToken = process.env.AGENT_API_TOKEN;
      if (!expectedAgentToken) {
        res.status(503).json({
          ok: false,
          error: "AGENT_API_TOKEN is not configured on the server",
        });
        return;
      }

      const provided = extractAgentToken(req);
      if (!tokensMatch(provided, expectedAgentToken)) {
        res.status(401).json({
          ok: false,
          error: "Unauthorized: invalid or missing agent token",
        });
        return;
      }

      const signingSecret = process.env.SESSION_ID_SECRET?.trim();
      if (!signingSecret) {
        res.status(503).json({
          ok: false,
          error: "SESSION_ID_SECRET is not configured on the server",
        });
        return;
      }

      const verifiedIdentity = extractVerifiedCallerIdentity(req, signingSecret);
      if (!verifiedIdentity) {
        res.status(401).json({
          ok: false,
          error:
            "Unauthorized: valid signed x-session-id, x-customer-id, and x-session-sig headers are required",
        });
        return;
      }

      const result = await handleToolCall(
        req.body,
        gatewayHooks(req, verifiedIdentity)
      );
      sendGatewayResponse(res, result);
    } catch (err) {
      next(err);
    }
  }
);

// 4. Safe dashboard simulator route: strictly fail-closed opt-in (must set ENABLE_DEMO_SCENARIOS=true)
app.post(
  "/api/demo/scenario",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (process.env.ENABLE_DEMO_SCENARIOS !== "true") {
        res.status(403).json({
          ok: false,
          error:
            "Demo scenarios are disabled. Set ENABLE_DEMO_SCENARIOS=true for local testing.",
        });
        return;
      }

      const parsed = DemoScenarioSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ ok: false, error: "Invalid demo scenario" });
        return;
      }
      // Demo "burst" fires 5 simultaneous identical refund requests against ORD-105
      // to demonstrate atomic pending-approval dedupe live (only 1 approval created!).
      // Uses an isolated "demo-burst" bucket + cooldown guard so clicking twice never
      // freezes the whole store, and keeps onApprovalCreated active so Telegram gets 1 card.
      if (parsed.data.scenario === "burst") {
        const burstBucket = "demo-burst";
        const [st, recentWrites, ord] = await Promise.all([
          getGatewayStateFromDb(),
          getRecentWriteCountForBucketInDb(burstBucket, RATE_WINDOW_MS),
          getOrderFromDb("ORD-105"),
        ]);

        if (!st.killSwitchActive && recentWrites + 5 > MAX_CALLS_PER_WINDOW) {
          const waitSec = Math.ceil(RATE_WINDOW_MS / 1000);
          res.status(429).json({
            status: "COOLDOWN",
            reason: `Burst test cooling down — wait ~${waitSec}s before firing another 5x burst (store stays armed)`,
            killSwitchTripped: false,
          });
          return;
        }

        const remaining = ord ? ord.amount - (ord.refundedAmount ?? 0) : 0;
        const burstAmount = remaining > 0 ? Math.min(1000, remaining) : 1000;
        const burstPayload = {
          tool: "refund_order",
          args: {
            orderId: "ORD-105",
            amount: burstAmount,
            reason: "Concurrent double-refund burst test",
            policyRef: "LOST_IN_TRANSIT",
          },
        };
        const hooks = {
          ...gatewayHooks(req),
          rateLimitBucket: burstBucket,
        };
        const results = await Promise.all(
          Array.from({ length: 5 }, () => handleToolCall(burstPayload, hooks))
        );
        const pendingCount = results.filter(
          (r) => r.status === "PENDING_APPROVAL"
        ).length;
        const pendingIds = new Set(
          results
            .filter((r) => r.status === "PENDING_APPROVAL")
            .map((r) => r.approval.id)
        );
        res.status(200).json({
          status: pendingIds.size === 1 ? "DEDUPED" : "BLOCKED",
          reason:
            pendingIds.size === 1
              ? `5x concurrent refunds fired — ${pendingCount} paused, EXACTLY 1 approval created${isTelegramConfigured() ? " (Telegram card sent)" : ""}`
              : results[0]?.reason ?? "Burst blocked by Fusebox",
          uniqueApprovalsCreated: pendingIds.size,
          killSwitchTripped: results.some(
            (r) => r.status === "BLOCKED" && r.killSwitchTripped
          ),
        });
        return;
      }

      let payload: unknown = DEMO_PAYLOADS[parsed.data.scenario];

      // For the demo refund button, clamp to ORD-105's remaining refundable balance
      // so the 4th click refunds the final ₹500 cleanly instead of tripping as an attack.
      if (parsed.data.scenario === "pause") {
        const ord = await getOrderFromDb("ORD-105");
        const remaining = ord ? ord.amount - (ord.refundedAmount ?? 0) : 0;
        if (remaining > 0) {
          payload = {
            tool: "refund_order",
            args: {
              orderId: "ORD-105",
              amount: Math.min(1000, remaining),
              reason: "Package lost in transit (demo partial refund)",
              policyRef: "LOST_IN_TRANSIT",
            },
          };
        }
      }

      // Use explicit x-session-id if provided, otherwise "default" so dashboard
      // inject/delete buttons visibly trip the Main Switch hero card.
      const result = await handleToolCall(payload, gatewayHooks(req));
      sendGatewayResponse(res, result);
    } catch (err) {
      next(err);
    }
  }
);

// 5A. Human-only manual kill-switch freeze (works independent of demo mode or order status!)
app.post(
  "/api/kill-switch/freeze",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const expectedToken = process.env.ADMIN_RESET_TOKEN;
      if (!expectedToken) {
        res.status(503).json({
          ok: false,
          error: "ADMIN_RESET_TOKEN is not configured on the server",
        });
        return;
      }

      const provided = req.header("x-admin-token") ?? "";
      if (!tokensMatch(provided, expectedToken)) {
        res.status(401).json({
          ok: false,
          error: "Unauthorized: invalid or missing x-admin-token",
        });
        return;
      }

      const reason = "Manual emergency freeze by operator";
      await tripKillSwitchInDb(reason);
      await logAuditEventInDb({
        tool: "system",
        verdict: "BLOCK",
        reason,
        payload: {},
        tripKillSwitch: true,
      });

      if (isTelegramAlertsActive()) {
        try {
          await sendKillSwitchAlert(reason);
        } catch (err) {
          console.error(
            "[TELEGRAM ALERT ERROR]",
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      res.json({ ok: true, message: "Kill-switch engaged — agent frozen" });
    } catch (err) {
      next(err);
    }
  }
);

// 5B. Human-only kill-switch reset (protected by ADMIN_RESET_TOKEN — fails closed!)
app.post(
  "/api/kill-switch/reset",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const expectedToken = process.env.ADMIN_RESET_TOKEN;
      if (!expectedToken) {
        res.status(503).json({
          ok: false,
          error: "ADMIN_RESET_TOKEN is not configured on the server",
        });
        return;
      }

      const provided = req.header("x-admin-token") ?? "";
      if (!tokensMatch(provided, expectedToken)) {
        res.status(401).json({
          ok: false,
          error: "Unauthorized: invalid or missing x-admin-token",
        });
        return;
      }

      await resetKillSwitchInDb();

      res.json({ ok: true, message: "Kill-switch reset cleanly" });
    } catch (err) {
      next(err);
    }
  }
);

// 5C. Human-only single-session breaker unblock (protected by ADMIN_RESET_TOKEN)
const UnblockSessionSchema = z
  .object({
    bucket: z.string().min(1).max(64).regex(/^[A-Za-z0-9_.:-]+$/),
  })
  .strict();

app.post(
  "/api/sessions/unblock",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const expectedToken = process.env.ADMIN_RESET_TOKEN;
      if (!expectedToken) {
        res.status(503).json({
          ok: false,
          error: "ADMIN_RESET_TOKEN is not configured on the server",
        });
        return;
      }

      const provided = req.header("x-admin-token") ?? "";
      if (!tokensMatch(provided, expectedToken)) {
        res.status(401).json({
          ok: false,
          error: "Unauthorized: invalid or missing x-admin-token",
        });
        return;
      }

      const parsed = UnblockSessionSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ ok: false, error: "Invalid session bucket" });
        return;
      }

      await unblockSessionInDb(parsed.data.bucket);
      res.json({ ok: true, message: `Session ${parsed.data.bucket} unblocked` });
    } catch (err) {
      next(err);
    }
  }
);

// Global error handler — maps body-parser errors cleanly and never leaks stack traces
app.use(
  (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const e = err as { status?: number; statusCode?: number; type?: string; message?: string };
    if (e?.type === "entity.too.large" || e?.status === 413) {
      res.status(413).json({ ok: false, error: "Payload too large (max 32kb)" });
      return;
    }
    if (e?.type === "entity.parse.failed" || e?.status === 400) {
      res.status(400).json({ ok: false, error: "Malformed JSON payload" });
      return;
    }
    console.error("[GATEWAY ERROR]", e?.message ?? "Internal server error");
    res.status(500).json({ ok: false, error: "Internal gateway error" });
  }
);

const PORT = Number(process.env.PORT ?? 3000);

// Only start listening when run directly (makes automated testing easy)
const isMainModule =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(process.argv[1]!).href;

if (isMainModule) {
  app.listen(PORT, () => {
    console.log(
      `Fusebox AI Circuit Breaker listening on http://localhost:${PORT}`
    );
    if (isTelegramConfigured()) {
      startTelegramPolling();
      console.log("Telegram 1-tap approval bot polling active.");
    } else {
      console.log("Telegram env vars missing — running without bot alerts.");
    }
  });
}
