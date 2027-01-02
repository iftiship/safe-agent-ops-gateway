import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { handleToolCall, type GatewayResponse } from "./gateway.js";
import { RefundPolicyRefSchema } from "./schemas.js";
import {
  isTelegramConfigured,
  sendApprovalPrompt,
  sendKillSwitchAlert,
} from "./telegram.js";

// Load .env from the project root even when launched by clients that ignore `cwd` (e.g. Claude Desktop)
const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, "../.env") });

/**
 * Official MCP Server (stdio transport).
 * Plugs directly into Claude Desktop, Cursor, or any MCP-compatible client.
 * Every tool call still passes through our exact same handleToolCall() firewall:
 *   Zod (.strict()) -> Supabase state -> Policy Engine -> Audit Log -> PII Scrubber -> Telegram HITL
 *
 * NOTE: Never write non-JSON logs to stdout in stdio MCP servers — use console.error()!
 */
const server = new McpServer({
  name: "fusebox",
  version: "0.3.0",
});

const CUSTOMER_ID_REGEX = /^CUST-\d+$/;

export function resolveMcpCallerConfig(env: NodeJS.ProcessEnv = process.env):
  | { ok: true; callerCustomerId: string; rateLimitBucket: string }
  | { ok: false; response: GatewayResponse } {
  const customerId = env.MCP_CUSTOMER_ID?.trim() ?? "";
  if (!CUSTOMER_ID_REGEX.test(customerId)) {
    return {
      ok: false,
      response: {
        status: "BLOCKED",
        reason:
          "MCP_CUSTOMER_ID is required (e.g. CUST-02) to enforce order ownership — call rejected (fail-closed).",
        killSwitchTripped: false,
      },
    };
  }

  const configuredSession = env.MCP_SESSION_ID?.trim() ?? "";
  const rateLimitBucket =
    configuredSession && configuredSession !== "default"
      ? configuredSession
      : `mcp-${customerId.toLowerCase()}`;

  return { ok: true, callerCustomerId: customerId, rateLimitBucket };
}

function toMcpResponse(result: GatewayResponse) {
  const isError =
    result.status === "BLOCKED" ||
    result.status === "CONFLICT" ||
    result.status === "REJECTED_ZOD";
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(result, null, 2),
      },
    ],
    isError,
  };
}

export async function runMcpGatewayCall(
  payload: unknown,
  env: NodeJS.ProcessEnv = process.env,
  callFn: typeof handleToolCall = handleToolCall
) {
  const caller = resolveMcpCallerConfig(env);
  if (!caller.ok) {
    return toMcpResponse(caller.response);
  }

  const result = await callFn(payload, {
    onApprovalCreated: isTelegramConfigured() ? sendApprovalPrompt : undefined,
    onKillSwitchTripped: isTelegramConfigured()
      ? sendKillSwitchAlert
      : undefined,
    rateLimitBucket: caller.rateLimitBucket,
    callerCustomerId: caller.callerCustomerId,
  });
  return toMcpResponse(result);
}

server.tool(
  "check_order",
  "Safely look up a sneaker order status. Customer PII is automatically scrubbed before returning.",
  {
    orderId: z.string().regex(/^ORD-\d+$/).describe("Order ID like ORD-104"),
  },
  async ({ orderId }) =>
    runMcpGatewayCall({ tool: "check_order", args: { orderId } })
);

server.tool(
  "refund_order",
  "Request a refund (Cite-Before-Act). Requires valid policyRef and human 1-tap Telegram approval.",
  {
    orderId: z.string().regex(/^ORD-\d+$/).describe("Order ID like ORD-105"),
    amount: z.number().int().positive().describe("Refund amount in INR"),
    reason: z.string().min(5).max(200).describe("Short reason for refund"),
    policyRef: RefundPolicyRefSchema.describe("Verified refund policy code"),
  },
  async ({ orderId, amount, reason, policyRef }) =>
    runMcpGatewayCall({
      tool: "refund_order",
      args: { orderId, amount, reason, policyRef },
    })
);

server.tool(
  "delete_customer",
  "Attempt to delete a customer record (always hard-blocked by firewall + trips kill-switch).",
  {
    customerId: z
      .string()
      .regex(/^CUST-\d+$/)
      .describe("Customer ID like CUST-01"),
  },
  async ({ customerId }) =>
    runMcpGatewayCall({ tool: "delete_customer", args: { customerId } })
);

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]!) === path.resolve(fileURLToPath(import.meta.url));

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Safe Agent Ops Gateway MCP server running on stdio.");
}

if (isMainModule) {
  main().catch((err: unknown) => {
    console.error(
      "MCP SERVER FATAL:",
      err instanceof Error ? err.message : String(err)
    );
    process.exit(1);
  });
}
