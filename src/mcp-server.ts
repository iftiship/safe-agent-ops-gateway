import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { handleToolCall } from "./gateway.js";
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

function gatewayHooks() {
  return {
    onApprovalCreated: isTelegramConfigured() ? sendApprovalPrompt : undefined,
    onKillSwitchTripped: isTelegramConfigured()
      ? sendKillSwitchAlert
      : undefined,
    rateLimitBucket: process.env.MCP_SESSION_ID?.trim() || undefined,
    callerCustomerId: process.env.MCP_CUSTOMER_ID?.trim() || undefined,
  };
}

function toMcpResponse(result: Awaited<ReturnType<typeof handleToolCall>>) {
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

server.tool(
  "check_order",
  "Safely look up a sneaker order status. Customer PII is automatically scrubbed before returning.",
  {
    orderId: z.string().regex(/^ORD-\d+$/).describe("Order ID like ORD-104"),
  },
  async ({ orderId }) => {
    const result = await handleToolCall(
      { tool: "check_order", args: { orderId } },
      gatewayHooks()
    );
    return toMcpResponse(result);
  }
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
  async ({ orderId, amount, reason, policyRef }) => {
    const result = await handleToolCall(
      {
        tool: "refund_order",
        args: { orderId, amount, reason, policyRef },
      },
      gatewayHooks()
    );
    return toMcpResponse(result);
  }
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
  async ({ customerId }) => {
    const result = await handleToolCall(
      { tool: "delete_customer", args: { customerId } },
      gatewayHooks()
    );
    return toMcpResponse(result);
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Safe Agent Ops Gateway MCP server running on stdio.");
}

main().catch((err: unknown) => {
  console.error(
    "MCP SERVER FATAL:",
    err instanceof Error ? err.message : String(err)
  );
  process.exit(1);
});
