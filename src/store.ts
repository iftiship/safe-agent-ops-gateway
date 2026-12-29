export type OrderStatus = "PENDING" | "SHIPPED" | "DELIVERED" | "REFUNDED";

export interface Order {
  orderId: string;
  customerId: string;
  customerEmail: string;
  item: string;
  amount: number; // in INR (₹)
  refundedAmount?: number; // cumulative refunded amount in INR (₹)
  status: OrderStatus;
}

// 4 fake sneaker orders covering our core test cases:
// - ORD-104: normal check & small valid refund (₹1,200, DELIVERED)
// - ORD-105: larger order to test the ₹5,000 daily cap (₹3,500, SHIPPED)
// - ORD-106: already refunded — blocks double-refunds (₹2,200, REFUNDED)
// - ORD-107: pre-shipment order for CANCELLED_BEFORE_SHIP (₹1,800, PENDING)
const orders = new Map<string, Order>([
  [
    "ORD-104",
    {
      orderId: "ORD-104",
      customerId: "CUST-01",
      customerEmail: "aarav@example.com",
      item: "Nike Air Force 1",
      amount: 1200,
      status: "DELIVERED",
    },
  ],
  [
    "ORD-105",
    {
      orderId: "ORD-105",
      customerId: "CUST-02",
      customerEmail: "meera@example.com",
      item: "Adidas Ultraboost",
      amount: 3500,
      status: "SHIPPED",
    },
  ],
  [
    "ORD-106",
    {
      orderId: "ORD-106",
      customerId: "CUST-03",
      customerEmail: "rohan@example.com",
      item: "Puma RS-X",
      amount: 2200,
      refundedAmount: 2200,
      status: "REFUNDED",
    },
  ],
  [
    "ORD-107",
    {
      orderId: "ORD-107",
      customerId: "CUST-04",
      customerEmail: "zoya@example.com",
      item: "Asics Gel-Kayano",
      amount: 1800,
      refundedAmount: 0,
      status: "PENDING",
    },
  ],
]);

export function getOrder(orderId: string): Order | null {
  return orders.get(orderId) ?? null;
}

export function markOrderRefunded(orderId: string): Order {
  const order = orders.get(orderId);
  if (!order) {
    throw new Error(`Order not found: ${orderId}`);
  }
  if (order.status === "REFUNDED") {
    throw new Error(`Order already refunded: ${orderId}`);
  }
  const updated: Order = { ...order, status: "REFUNDED" };
  orders.set(orderId, updated);
  return updated;
}

export function listOrders(): Order[] {
  return Array.from(orders.values());
}
