import "dotenv/config";
import {
  approveAndExecuteRefundInDb,
  rejectApprovalRequestInDb,
  setApprovalTelegramMessageId,
  type DbApprovalRequest,
} from "./db.js";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function getTelegramConfig(): { token: string; allowedUserId: string } {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const allowedUserId = process.env.TELEGRAM_ALLOWED_USER_ID;

  if (!token || !allowedUserId) {
    throw new Error(
      "Missing TELEGRAM_BOT_TOKEN or TELEGRAM_ALLOWED_USER_ID in .env"
    );
  }

  return { token, allowedUserId };
}

export function isTelegramConfigured(): boolean {
  return Boolean(
    process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_ALLOWED_USER_ID
  );
}

// Escape HTML so attacker-injected text inside `reason` cannot break Telegram formatting
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

export const DEFAULT_TELEGRAM_TIMEOUT_MS = 8_000;
export const TELEGRAM_POLL_TIMEOUT_MS = 30_000;

async function telegramApi<T = unknown>(
  method: string,
  body: Record<string, unknown>,
  timeoutMs: number = DEFAULT_TELEGRAM_TIMEOUT_MS
): Promise<{ ok: boolean; result?: T; description?: string }> {
  const { token } = getTelegramConfig();
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  return (await res.json()) as {
    ok: boolean;
    result?: T;
    description?: string;
  };
}

function formatInr(amount: number): string {
  return `₹${amount.toLocaleString("en-IN")}`;
}

/**
 * Builds the HTML Telegram approval card.
 * When `req.preview` is attached, displays verified database math (order balance
 * & daily cap impact) so operators never approve blindly off AI text alone (OWASP ASI09).
 */
export function formatApprovalCardText(req: DbApprovalRequest): string {
  const lines = ["⚡ <b>Fusebox — Approval Needed</b>", ""];

  if (req.preview) {
    const p = req.preview;
    const capLeftAfter = Math.max(0, p.dailyCapInr - p.spentAfterInr);
    lines.push(
      `<b>Order:</b> <code>${escapeHtml(req.orderId)}</code> — ${escapeHtml(p.orderItem)} (<code>${escapeHtml(p.orderStatus)}</code>)`,
      `<b>Refund:</b> ${formatInr(req.amount)}`,
      `<b>Order Balance:</b> ${formatInr(p.orderAmount)} → <b>${formatInr(Math.max(0, p.remainingAfter))} left</b> <i>(refunded: ${formatInr(p.alreadyRefunded)})</i>`,
      `<b>Daily Cap After:</b> ${formatInr(p.spentAfterInr)} / ${formatInr(p.dailyCapInr)} <i>(${formatInr(capLeftAfter)} left today)</i>`
    );
  } else {
    lines.push(
      `<b>Order:</b> <code>${escapeHtml(req.orderId)}</code>`,
      `<b>Refund:</b> ${formatInr(req.amount)}`
    );
  }

  lines.push(
    `<b>Policy Ref:</b> <code>${escapeHtml(req.policyRef)}</code>`,
    `<b>AI Reason:</b> ${escapeHtml(req.reason)}`,
    "",
    "⏳ <i>Expires in 2 minutes. Only your account can decide.</i>"
  );

  return lines.join("\n");
}

/**
 * Sends a 1-tap Approve / Reject card to your private Telegram chat.
 */
export async function sendApprovalPrompt(
  req: DbApprovalRequest
): Promise<void> {
  const { allowedUserId } = getTelegramConfig();

  const text = formatApprovalCardText(req);

  const res = await telegramApi<{ message_id: number }>("sendMessage", {
    chat_id: allowedUserId,
    text,
    parse_mode: "HTML",
    reply_markup: {
      inline_keyboard: [
        [
          { text: "✅ Approve", callback_data: `approve:${req.id}` },
          { text: "❌ Reject", callback_data: `reject:${req.id}` },
        ],
      ],
    },
  });

  if (!res.ok || !res.result) {
    throw new Error(
      `Failed to send Telegram approval prompt: ${res.description ?? "unknown error"}`
    );
  }

  await setApprovalTelegramMessageId(req.id, res.result.message_id);
}

/**
 * Sends an instant security alert when an attack trips the kill-switch.
 */
export async function sendKillSwitchAlert(reason: string): Promise<void> {
  if (!isTelegramConfigured()) return;
  const { allowedUserId } = getTelegramConfig();

  await telegramApi("sendMessage", {
    chat_id: allowedUserId,
    parse_mode: "HTML",
    text: [
      "🚨 <b>FUSEBOX — BREAKER TRIPPED</b>",
      "",
      `<b>Reason:</b> ${escapeHtml(reason)}`,
      "",
      "🔒 Blocked safely until you unblock or reset it.",
    ].join("\n"),
  });
}

interface TelegramUpdate {
  update_id: number;
  callback_query?: {
    id: string;
    from: { id: number; username?: string; first_name?: string };
    data?: string;
    message?: { chat: { id: number }; message_id: number; text?: string };
  };
}

async function handleCallbackQuery(
  cb: NonNullable<TelegramUpdate["callback_query"]>
): Promise<void> {
  const { allowedUserId } = getTelegramConfig();

  // Security check #1: ONLY accept taps from your allowlisted Telegram user ID
  if (String(cb.from.id) !== allowedUserId) {
    await telegramApi("answerCallbackQuery", {
      callback_query_id: cb.id,
      text: "Unauthorized user.",
      show_alert: true,
    });
    return;
  }

  const rawData = cb.data ?? "";
  const [action, approvalId] = rawData.split(":");

  if (
    (action !== "approve" && action !== "reject") ||
    !approvalId ||
    !UUID_REGEX.test(approvalId)
  ) {
    await telegramApi("answerCallbackQuery", {
      callback_query_id: cb.id,
      text: "Invalid approval action.",
      show_alert: true,
    });
    return;
  }

  const actor = cb.from.username
    ? `telegram:@${cb.from.username}`
    : `telegram:${cb.from.id}`;

  let toastText = "";
  let finalHeader = "";
  let finalDetail = "";

  if (action === "approve") {
    const result = await approveAndExecuteRefundInDb(approvalId, actor);
    if (result.ok) {
      toastText = `Refunded ₹${result.amount} on ${result.order_id}`;
      finalHeader = "✅ <b>APPROVED &amp; REFUNDED</b>";
      finalDetail = `Order <code>${escapeHtml(result.order_id ?? "")}</code> — ₹${result.amount}\nDaily spend: ₹${result.spent_today_inr} / ₹${result.daily_cap_inr}`;
    } else if (result.code === "EXPIRED") {
      toastText = "Approval expired!";
      finalHeader = "⏰ <b>EXPIRED</b>";
      finalDetail = "Too late — request timed out and was blocked.";
    } else if (result.code === "SESSION_QUARANTINED") {
      toastText = "Blocked: requesting session is quarantined.";
      finalHeader = "🛑 <b>SESSION QUARANTINED</b>";
      finalDetail = escapeHtml(
        result.message ?? "Originating session is quarantined; refund blocked."
      );
    } else {
      toastText = result.message ?? result.code;
      finalHeader = "🛑 <b>NOT EXECUTED</b>";
      finalDetail = escapeHtml(result.message ?? result.code);
    }
  } else {
    const result = await rejectApprovalRequestInDb(approvalId, actor);
    if (result.ok) {
      toastText = "Refund rejected.";
      finalHeader = "❌ <b>REJECTED</b>";
      finalDetail = escapeHtml(result.message);
    } else {
      toastText = result.message;
      finalHeader = "ℹ️ <b>ALREADY DECIDED</b>";
      finalDetail = escapeHtml(result.message);
    }
  }

  await telegramApi("answerCallbackQuery", {
    callback_query_id: cb.id,
    text: toastText,
  });

  // Remove inline buttons immediately so double-tapping is visually impossible too
  if (cb.message) {
    await telegramApi("editMessageText", {
      chat_id: cb.message.chat.id,
      message_id: cb.message.message_id,
      parse_mode: "HTML",
      text: `${finalHeader}\n\n${finalDetail}\n\n<i>Decided by ${escapeHtml(actor)}</i>`,
    });
  }
}

/**
 * Starts long-polling Telegram for button taps (no ngrok or public webhook needed!).
 * Returns a stop() function for clean shutdown.
 */
export function startTelegramPolling(): () => void {
  let stopped = false;
  let offset = 0;

  async function loop(): Promise<void> {
    while (!stopped) {
      try {
        const res = await telegramApi<TelegramUpdate[]>(
          "getUpdates",
          {
            offset,
            timeout: 20,
            allowed_updates: ["callback_query"],
          },
          TELEGRAM_POLL_TIMEOUT_MS
        );

        if (res.ok && Array.isArray(res.result)) {
          for (const update of res.result) {
            offset = update.update_id + 1;
            if (update.callback_query) {
              await handleCallbackQuery(update.callback_query);
            }
          }
        } else if (!res.ok) {
          console.error(
            "[TELEGRAM POLL API ERROR]",
            res.description ?? "unknown Telegram API error"
          );
          await new Promise((r) => setTimeout(r, 3000));
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error("[TELEGRAM POLL ERROR]", msg);
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  }

  void loop();

  return () => {
    stopped = true;
  };
}
