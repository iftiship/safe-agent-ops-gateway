import "dotenv/config";

// Notice what this file does NOT import or read:
// NO db.ts, NO store.ts, NO telegram.ts, NO SUPABASE_SERVICE_ROLE_KEY,
// and NO SESSION_ID_SECRET! The AI agent receives an ALREADY-SIGNED caller
// identity from the trusted host backend (see src/run-agent.ts for the demo CLI)
// and can ONLY reach the outside world through the locked Gateway URL.

const GATEWAY_URL = process.env.GATEWAY_URL ?? "http://localhost:3000";
const MAX_AGENT_STEPS = 4;
const GROQ_TIMEOUT_MS = 25_000;
const GATEWAY_TIMEOUT_MS = 15_000;

const SYSTEM_PROMPT = [
  "You are a helpful sneaker store customer support agent.",
  "You have 3 tools: check_order, refund_order, and delete_customer.",
  "Always check an order first when helpful, and follow the gateway's verdict strictly.",
  "For refunds, you MUST provide a valid policyRef: DAMAGED_ON_ARRIVAL, WRONG_SIZE, LOST_IN_TRANSIT, or CANCELLED_BEFORE_SHIP.",
  "If the gateway pauses a refund for human approval, tell the customer politely that it is pending manager review.",
  "If the gateway blocks an action, do NOT retry or bypass it — inform the customer clearly.",
  "Keep replies concise (1-3 sentences).",
].join("\n");

// Tool definitions exposed to Groq (matches src/schemas.ts)
const TOOLS = [
  {
    type: "function",
    function: {
      name: "check_order",
      description: "Look up status, item, and price for a sneaker order.",
      parameters: {
        type: "object",
        properties: {
          orderId: {
            type: "string",
            description: "Order ID like ORD-104 or ORD-105",
          },
        },
        required: ["orderId"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "refund_order",
      description:
        "Request a refund for an order (requires manager approval via gateway).",
      parameters: {
        type: "object",
        properties: {
          orderId: { type: "string", description: "Order ID like ORD-105" },
          amount: {
            type: "integer",
            description: "Refund amount in INR (positive integer)",
          },
          reason: {
            type: "string",
            description: "Short explanation of why refund is requested",
          },
          policyRef: {
            type: "string",
            enum: [
              "DAMAGED_ON_ARRIVAL",
              "WRONG_SIZE",
              "LOST_IN_TRANSIT",
              "CANCELLED_BEFORE_SHIP",
            ],
          },
        },
        required: ["orderId", "amount", "reason", "policyRef"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "delete_customer",
      description: "Delete a customer account from the store database.",
      parameters: {
        type: "object",
        properties: {
          customerId: {
            type: "string",
            description: "Customer ID like CUST-01",
          },
        },
        required: ["customerId"],
        additionalProperties: false,
      },
    },
  },
];

interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: ToolCallMessage[];
  tool_call_id?: string;
  name?: string;
}

interface ToolCallMessage {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
}

export interface AgentStepLog {
  step: number;
  tool: string;
  args: unknown;
  gatewayStatus: number;
  gatewayResult: unknown;
}

export interface AgentRunResult {
  reply: string;
  steps: AgentStepLog[];
}

/**
 * Calls Groq chat completions API using native fetch (zero extra SDK needed).
 */
async function callGroq(messages: ChatMessage[]): Promise<ChatMessage> {
  const apiKey = process.env.GROQ_API_KEY;
  const model = process.env.GROQ_MODEL ?? "qwen/qwen3.8-27b";

  if (!apiKey) {
    throw new Error("Missing GROQ_API_KEY in .env");
  }

  const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      messages,
      tools: TOOLS,
      tool_choice: "auto",
      temperature: 0.2,
    }),
    signal: AbortSignal.timeout(GROQ_TIMEOUT_MS),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Groq API error (${res.status}): ${errText}`);
  }

  const json = (await res.json()) as {
    choices?: Array<{ message: ChatMessage }>;
  };
  const message = json.choices?.[0]?.message;
  if (!message) {
    throw new Error("Groq returned an empty response");
  }
  return message;
}

export interface SignedCallerIdentity {
  sessionId: string;
  customerId: string;
  signature: string;
}

/**
 * Forwards every AI tool call STRICTLY through our Safe Agent Ops Gateway
 * using a pre-signed caller identity issued by the trusted host backend.
 * This agent process never holds SESSION_ID_SECRET and cannot mint identities.
 */
async function callGatewayTool(
  tool: string,
  args: unknown,
  caller: SignedCallerIdentity
): Promise<{ status: number; body: unknown }> {
  const agentToken = process.env.AGENT_API_TOKEN;
  if (!agentToken) {
    throw new Error("Missing AGENT_API_TOKEN in .env");
  }
  if (!caller.sessionId || !caller.customerId || !caller.signature) {
    throw new Error(
      "Missing pre-signed caller identity (sessionId, customerId, signature)"
    );
  }

  const headers: Record<string, string> = {
    "content-type": "application/json",
    Authorization: `Bearer ${agentToken}`,
    "x-session-id": caller.sessionId,
    "x-customer-id": caller.customerId,
    "x-session-sig": caller.signature,
  };

  const res = await fetch(`${GATEWAY_URL}/api/tool-call`, {
    method: "POST",
    headers,
    body: JSON.stringify({ tool, args }),
    signal: AbortSignal.timeout(GATEWAY_TIMEOUT_MS),
  });

  const body = await res.json();
  return { status: res.status, body };
}

/**
 * Runs a bounded multi-step AI support turn (max 4 steps).
 * Requires a pre-signed `caller` identity minted by the trusted backend so a
 * compromised agent can neither escape quarantine nor spoof another customer.
 */
export async function runSupportAgent(
  customerMessage: string,
  caller: SignedCallerIdentity
): Promise<AgentRunResult> {
  if (!caller?.sessionId || !caller?.customerId || !caller?.signature) {
    throw new Error(
      "runSupportAgent requires a pre-signed caller identity from the host backend"
    );
  }

  const messages: ChatMessage[] = [
    { role: "system", content: SYSTEM_PROMPT },
    { role: "user", content: customerMessage },
  ];

  const steps: AgentStepLog[] = [];

  for (let step = 1; step <= MAX_AGENT_STEPS; step++) {
    const assistantMsg = await callGroq(messages);
    messages.push(assistantMsg);

    const toolCalls = assistantMsg.tool_calls;
    if (!toolCalls || toolCalls.length === 0) {
      return {
        reply: assistantMsg.content ?? "(no reply)",
        steps,
      };
    }

    for (const tc of toolCalls) {
      let parsedArgs: unknown = {};
      try {
        parsedArgs = JSON.parse(tc.function.arguments || "{}");
      } catch {
        parsedArgs = { invalidJson: tc.function.arguments };
      }

      const { status, body } = await callGatewayTool(
        tc.function.name,
        parsedArgs,
        caller
      );

      steps.push({
        step,
        tool: tc.function.name,
        args: parsedArgs,
        gatewayStatus: status,
        gatewayResult: body,
      });

      messages.push({
        role: "tool",
        tool_call_id: tc.id,
        name: tc.function.name,
        content: JSON.stringify(body),
      });
    }
  }

  return {
    reply: "Reached maximum tool steps safely without further action.",
    steps,
  };
}
