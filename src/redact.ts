// Outbound DLP / Scrubber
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

// Matches 10-digit Indian phone numbers (with optional +91 / separators including dots)
// Negative lookbehind prevents slicing the trailing 10 digits of longer IDs.
const PHONE_REGEX = /(?<![+\d])(?:\+91[\s.-]?)?[6-9]\d{4}[\s.-]?\d{5}\b/g;

// Matches UAE phone numbers in international formats:
// +971 50 123 4567, 00971501234567, 971501234567, +971 (0)50 123 4567, +971 4 123 4567, +971.50.123.4567
const UAE_INTL_PHONE_REGEX =
  /(?:\+|00)?971[\s.-]?(?:\(0\)[\s.-]?|0)?(?:5[024568]|[234679])[\s.-]?\d{3}[\s.-]?\d{4}\b/g;

// Matches local UAE mobile AND landline numbers (with space, dash, or dot separators):
// 050 123 4567, 050.123.4567, 052-123-4567, 0551234567, 04 123 4567, 02-123-4567, etc.
const UAE_LOCAL_PHONE_REGEX =
  /\b0(?:5[024568]|[234679])[\s.-]?\d{3}[\s.-]?\d{4}\b/g;

// Matches Indian UPI Virtual Payment Addresses (must run BEFORE EMAIL_REGEX)
const UPI_ID_REGEX =
  /\b[a-zA-Z0-9._-]+@(?:upi|okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptsbi|ptaxis|ptyes|pthdfc|apl|waicici|wahdfcbank|wasbi|waaxis|jio|freecharge|airtel|icici|hdfcbank|sbi|kotak|fbl|postbank|federal|indus|rbl|yesbank|barodampay|idfcbank)\b/gi;

// Matches Indian PAN cards (5 uppercase letters + 4 digits + 1 uppercase letter)
const PAN_REGEX = /\b[A-Z]{5}\d{4}[A-Z]\b/g;

// Matches UAE Emirates IDs (784-YYYY-NNNNNNN-N with optional dashes/spaces)
const EMIRATES_ID_REGEX = /\b784[\s-]?\d{4}[\s-]?\d{7}[\s-]?\d\b/g;

// Candidate 12-digit Indian Aadhaar numbers (starting with 2-9, grouped 4-4-4 or contiguous)
const AADHAAR_CANDIDATE_REGEX = /(?<![+\d])\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b(?!\d)/g;

// Candidate 13-19 digit payment card numbers (Visa, Mastercard, Amex, RuPay, Discover, etc.)
// Uses [ -]? (not \s) so separate numbers across newlines are never merged.
const CARD_CANDIDATE_REGEX = /(?<![+\d])\b\d(?:[ -]?\d){12,18}\b(?!\d)/g;

const AADHAAR_LABEL_REGEX = /\b(?:aadhaar|aadhar|uidai|uid)\b[\s:#=-]*$/i;
const NON_ID_LABEL_REGEX =
  /\b(?:tracking|track|awb|waybill|courier|shipment|parcel|docket|consignment|order|ord|invoice|inv|ref|reference|pkg|package|utr|rrn|txn|txnid|lr|cn)(?:\s+(?:no|num|number|id|code))?[\s:#=-]*$/i;

// Standard UIDAI Verhoeff checksum tables (eliminates ~90% of random 12-digit false positives)
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

export function isValidVerhoeff(digits: string): boolean {
  if (!/^\d{12}$/.test(digits)) return false;
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = Number(digits[digits.length - 1 - i]);
    c = VERHOEFF_D[c]![VERHOEFF_P[i % 8]![d]!]!;
  }
  return c === 0;
}

/**
 * Standard Luhn mod-10 checksum for 13-19 digit payment card numbers.
 * Rejects repeated-digit placeholders (e.g. 0000000000000000).
 */
export function isValidLuhn(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits) || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function redactCardNumbers(input: string): string {
  return input.replace(CARD_CANDIDATE_REGEX, (match, offset: number) => {
    const before = input.slice(Math.max(0, offset - 28), offset);
    if (NON_ID_LABEL_REGEX.test(before)) {
      return match;
    }
    const digits = match.replace(/[ -]/g, "");
    return isValidLuhn(digits) ? "[REDACTED_CARD]" : match;
  });
}

function redactAadhaar(input: string): string {
  return input.replace(AADHAAR_CANDIDATE_REGEX, (match, offset: number) => {
    const before = input.slice(Math.max(0, offset - 28), offset);
    if (AADHAAR_LABEL_REGEX.test(before)) {
      return "[REDACTED_AADHAAR]";
    }
    if (NON_ID_LABEL_REGEX.test(before)) {
      return match;
    }
    // Skip 12-digit slices inside longer grouped numbers (e.g. non-Luhn 16-digit IDs/cards)
    const before2 = input.slice(Math.max(0, offset - 2), offset);
    const after2 = input.slice(offset + match.length, offset + match.length + 2);
    if (/\d[ -]$/.test(before2) || /^[ -]\d/.test(after2)) {
      return match;
    }
    const digits = match.replace(/[\s-]/g, "");
    return isValidVerhoeff(digits) ? "[REDACTED_AADHAAR]" : match;
  });
}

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
  out = redactCardNumbers(out);
  out = redactAadhaar(out);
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
