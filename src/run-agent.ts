import "dotenv/config";
import crypto from "node:crypto";
import { runSupportAgent, type SignedCallerIdentity } from "./agent.js";

/**
 * Trusted demo CLI host wrapper.
 * Simulates your store backend: reads SESSION_ID_SECRET, signs a single
 * (sessionId | customerId) pair, and passes ONLY the pre-signed identity
 * into src/agent.ts. The agent module itself never sees SESSION_ID_SECRET.
 *
 * Usage:
 *   npm run agent -- --session=cust-42 --customer=CUST-02 "Where is my order ORD-105?"
 */
function signCallerIdentity(
  sessionId: string,
  customerId: string
): SignedCallerIdentity {
  const secret = process.env.SESSION_ID_SECRET?.trim();
  if (!secret) {
    throw new Error("Missing SESSION_ID_SECRET in .env");
  }
  const signature = crypto
    .createHmac("sha256", secret)
    .update(`${sessionId}|${customerId}`)
    .digest("hex");
  return { sessionId, customerId, signature };
}

const rawArgs = process.argv.slice(2);
let sessionId: string | undefined;
let customerId: string | undefined;
const promptParts: string[] = [];

for (let i = 0; i < rawArgs.length; i++) {
  const arg = rawArgs[i]!;
  if (arg.startsWith("--session=")) {
    sessionId = arg.slice("--session=".length).trim() || undefined;
  } else if (arg === "--session" && rawArgs[i + 1]) {
    sessionId = rawArgs[i + 1]!.trim() || undefined;
    i++;
  } else if (arg.startsWith("--customer=")) {
    customerId = arg.slice("--customer=".length).trim() || undefined;
  } else if (arg === "--customer" && rawArgs[i + 1]) {
    customerId = rawArgs[i + 1]!.trim() || undefined;
    i++;
  } else {
    promptParts.push(arg);
  }
}

const activeSessionId = sessionId ?? `agent-${crypto.randomUUID().slice(0, 12)}`;
const activeCustomerId = customerId ?? "CUST-02";
const prompt = promptParts.join(" ").trim() || "Where is my order ORD-105?";

console.log(
  `\n[Session: ${activeSessionId} | Customer: ${activeCustomerId}] Customer: "${prompt}"\n`
);

const caller = signCallerIdentity(activeSessionId, activeCustomerId);

runSupportAgent(prompt, caller)
  .then((result) => {
    for (const s of result.steps) {
      console.log(
        `[Step ${s.step}] Tool=${s.tool} Args=${JSON.stringify(s.args)}`
      );
      console.log(
        `         Gateway (${s.gatewayStatus}) -> ${JSON.stringify(s.gatewayResult)}\n`
      );
    }
    console.log(`Agent Reply: ${result.reply}\n`);
  })
  .catch((err: unknown) => {
    console.error(
      "AGENT ERROR:",
      err instanceof Error ? err.message : String(err)
    );
    process.exit(1);
  });
