import { z } from "zod";

// Valid refund policy reasons (Cite-Before-Act):
// The AI must cite one of these real policies — free-text excuses aren't enough.
export const RefundPolicyRefSchema = z.enum([
  "DAMAGED_ON_ARRIVAL",
  "WRONG_SIZE",
  "LOST_IN_TRANSIT",
  "CANCELLED_BEFORE_SHIP",
]);

// .strict() rejects any unexpected extra fields (e.g. injected `overrideCap: true`)
export const CheckOrderInputSchema = z
  .object({
    orderId: z.string().regex(/^ORD-\d+$/, "orderId must look like ORD-104"),
  })
  .strict();

export const RefundOrderInputSchema = z
  .object({
    orderId: z.string().regex(/^ORD-\d+$/, "orderId must look like ORD-104"),
    amount: z.number().int().positive("amount must be a positive integer"),
    reason: z.string().min(5, "reason is too short").max(200, "reason is too long"),
    policyRef: RefundPolicyRefSchema,
  })
  .strict();

export const DeleteCustomerInputSchema = z
  .object({
    customerId: z.string().regex(/^CUST-\d+$/, "customerId must look like CUST-01"),
  })
  .strict();

// One single schema for every tool call entering our gateway
export const ToolCallSchema = z.discriminatedUnion("tool", [
  z
    .object({
      tool: z.literal("check_order"),
      args: CheckOrderInputSchema,
    })
    .strict(),
  z
    .object({
      tool: z.literal("refund_order"),
      args: RefundOrderInputSchema,
    })
    .strict(),
  z
    .object({
      tool: z.literal("delete_customer"),
      args: DeleteCustomerInputSchema,
    })
    .strict(),
]);

// Derive TypeScript types directly from Zod (single source of truth)
export type RefundPolicyRef = z.infer<typeof RefundPolicyRefSchema>;
export type CheckOrderInput = z.infer<typeof CheckOrderInputSchema>;
export type RefundOrderInput = z.infer<typeof RefundOrderInputSchema>;
export type DeleteCustomerInput = z.infer<typeof DeleteCustomerInputSchema>;
export type ToolCall = z.infer<typeof ToolCallSchema>;
