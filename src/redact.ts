// Outbound DLP / Scrubber (Step 3.1)
// Masks emails, phone numbers, and API keys BEFORE any tool output goes back to the AI.

const EMAIL_REGEX = /\b([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g;

// Matches common API keys & tokens (Supabase, OpenAI, Gemini, Groq, Bearer tokens)
const SECRET_PATTERNS: RegExp[] = [
  /sb_secret_[A-Za-z0-9_-]{10,}/g,
  /sk-[A-Za-z0-9_-]{16,}/g,
  /AIza[A-Za-z0-9_-]{20,}/g,
  /gsk_[A-Za-z0-9_-]{16,}/g,
  /Bearer\s+[A-Za-z0-9._-]{16,}/gi,
];

// Matches 10-digit Indian phone numbers (with optional +91 / separators)
const PHONE_REGEX = /(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g;

// Matches UAE phone numbers in international formats:
// +971 50 123 4567, 00971501234567, 971501234567, +971 (0)50 123 4567, +971 4 123 4567
const UAE_INTL_PHONE_REGEX =
  /(?:\+|00)?971[\s-]?(?:\(0\)[\s-]?|0)?(?:5[024568]|[234679])[\s-]?\d{3}[\s-]?\d{4}\b/g;

// Matches local UAE mobile numbers: 050 123 4567, 052-123-4567, 0551234567, etc.
const UAE_LOCAL_PHONE_REGEX = /\b05[024568][\s-]?\d{3}[\s-]?\d{4}\b/g;

// Matches Indian UPI Virtual Payment Addresses (must run BEFORE EMAIL_REGEX)
const UPI_ID_REGEX =
  /\b[a-zA-Z0-9._-]+@(?:upi|okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptsbi|ptaxis|ptyes|pthdfc|apl|waicici|wahdfcbank|wasbi|waaxis|jio|freecharge|airtel|icici|hdfcbank|sbi|kotak|fbl|postbank|federal|indus|rbl|yesbank|barodampay|idfcbank)\b/gi;

// Matches Indian PAN cards (5 uppercase letters + 4 digits + 1 uppercase letter)
const PAN_REGEX = /\b[A-Z]{5}\d{4}[A-Z]\b/g;

// Matches UAE Emirates IDs (784-YYYY-NNNNNNN-N with optional dashes/spaces)
const EMIRATES_ID_REGEX = /\b784[\s-]?\d{4}[\s-]?\d{7}[\s-]?\d\b/g;

// Matches Indian Aadhaar numbers (12 digits starting with 2-9, grouped 4-4-4 or contiguous)
const AADHAAR_REGEX = /(?<!\+)\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g;

export function redactString(input: string): string {
  let out = input;

  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, "[REDACTED_SECRET]");
  }

  out = out.replace(UPI_ID_REGEX, "[REDACTED_UPI]");
  out = out.replace(EMAIL_REGEX, "$1***@$2");
  out = out.replace(EMIRATES_ID_REGEX, "[REDACTED_EMIRATES_ID]");
  out = out.replace(UAE_INTL_PHONE_REGEX, "[REDACTED_PHONE]");
  out = out.replace(UAE_LOCAL_PHONE_REGEX, "[REDACTED_PHONE]");
  out = out.replace(AADHAAR_REGEX, "[REDACTED_AADHAAR]");
  out = out.replace(PAN_REGEX, "[REDACTED_PAN]");
  out = out.replace(PHONE_REGEX, "[REDACTED_PHONE]");

  return out;
}

/**
 * Recursively scrubs strings inside objects/arrays before returning data to an AI agent.
 */
export function redactValue<T>(value: T): T {
  if (typeof value === "string") {
    return redactString(value) as T;
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item)) as T;
  }

  if (value !== null && typeof value === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value)) {
      cleaned[key] = redactValue(val);
    }
    return cleaned as T;
  }

  return value;
}
