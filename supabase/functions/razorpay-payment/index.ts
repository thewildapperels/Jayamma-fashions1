// Jayamma Fashions — Razorpay Payment Edge Function (Supabase Deno Runtime)
// Project: dtztdotvdtkboximcaxa | Origin: https://jayammafashions.vercel.app
// Currency: INR ONLY | Mode: RAZORPAY TEST MODE ONLY (rzp_live_ rejected)
// Verified tables: customer_orders, customer_addresses, product_variants,
//   customer_order_tracking_events, customer_notifications, user_roles ('admin'),
//   razorpay_webhook_events.
// RPC: create_secure_customer_order(p_address_id uuid, p_items jsonb) -> uuid
//   Verified p_items elements: { variant_id: uuid, quantity: integer (1..99) }.

import { createClient, type SupabaseClient, type User } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const CURRENCY = 'INR' as const;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RZP_ID_RE = /^[a-zA-Z0-9_]{6,64}$/;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;
const DEFAULT_ALLOWED_ORIGINS = ['https://jayammafashions.vercel.app'];
const PRE_DISPATCH = new Set<CustomerOrderStatus>(['placed', 'confirmed', 'processing']);
const REUSABLE_RZP_STATUSES = new Set(['created', 'attempted']);
const ACTIVE_PAY_STATUSES = new Set(['captured', 'authorized', 'refunded']);
const STALE_WEBHOOK_MS = 5 * 60 * 1000;
const ORDER_PAYMENTS_PAGE_SIZE = 100;
const REFUNDS_PAGE_SIZE = 100;
const REFUNDS_MAX_PAGES = 10;
const ORDER_COLS =
  'id, customer_id, status, subtotal, shipping_fee, total, currency, payment_status, razorpay_order_id, razorpay_payment_id, payment_verified_at';

type CustomerOrderStatus = 'placed' | 'confirmed' | 'processing' | 'shipped' | 'delivered' | 'cancelled';
type PaymentStatus = 'pending' | 'paid' | 'failed' | 'refunded';
type NotificationType = 'order_update' | 'payment_update' | 'shipment_update' | 'promotion' | 'general';

type OrderRow = {
  id: string; customer_id: string; status: CustomerOrderStatus;
  subtotal: number; shipping_fee: number; total: number; currency: string;
  payment_status: PaymentStatus; razorpay_order_id: string | null;
  razorpay_payment_id: string | null; payment_verified_at: string | null;
};
type OrderSnap = Pick<OrderRow, 'id' | 'status' | 'payment_status'>;
type WebhookRow = {
  event_id: string; event_type: string; payload_hash: string;
  processing_status: string; received_at: string; processed_at: string | null; error_message: string | null;
};
type RzpOrder = { id: string; amount: number; currency: string; status: string };
type RzpPayment = {
  id: string; order_id: string; amount: number; amount_refunded?: number;
  refund_status?: 'null' | 'partial' | 'full' | null; currency: string;
  status: string; method?: string; created_at?: number; error_description?: string;
};
type RzpRefund = { id: string; payment_id: string; amount: number; currency?: string; status?: string };
type RzpList<T> = { count?: number; items?: T[] };
type FailureInspection =
  | { outcome: 'blocked_active'; payment: RzpPayment }
  | { outcome: 'in_flight'; payment: RzpPayment }
  | { outcome: 'confirmed_failed'; payment: RzpPayment }
  | { outcome: 'unverified'; reason: string };

class HttpError extends Error {
  status: number;
  details?: Record<string, unknown>;
  constructor(status: number, message: string, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

const enc = new TextEncoder();
const toHex = (buf: ArrayBuffer) =>
  Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256Hex = async (msg: string) => toHex(await crypto.subtle.digest('SHA-256', enc.encode(msg)));
const escapeLike = (v: string) => v.replace(/[\\%_]/g, '\\$&');
const toPaise = (major: number) => Math.round(Number(major) * 100);
const fmtInr = (paise: number) => `INR ${(paise / 100).toFixed(2)}`;
const normStatus = (v: unknown) => String(v ?? '').trim().toLowerCase();
const isClosedOrder = (o: OrderRow) => o.status === 'cancelled' || o.payment_status === 'refunded';

function parsePositivePaise(value: unknown): number | null {
  const n = Number(value);
  if (!Number.isFinite(n)) return null;
  const r = Math.round(n);
  return Number.isSafeInteger(r) && r > 0 && r === n ? r : null;
}

function safeTimingEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

function getCorsHeaders(req: Request): Record<string, string> {
  const allowed = new Set<string>(DEFAULT_ALLOWED_ORIGINS);
  for (const raw of (Deno.env.get('ALLOWED_ORIGINS')?.trim() ?? '').split(',')) {
    const clean = raw.trim().replace(/\/+$/, '');
    if (clean && clean !== '*') allowed.add(clean);
  }
  const headers: Record<string, string> = {
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-razorpay-signature, x-razorpay-event-id',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
  const origin = (req.headers.get('Origin') ?? '').trim().replace(/\/+$/, '');
  if (origin && allowed.has(origin)) headers['Access-Control-Allow-Origin'] = origin;
  return headers;
}

function jsonResponse(body: unknown, status = 200, corsHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...(corsHeaders ?? {}), 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

function envRequired(name: string): string {
  const value = Deno.env.get(name)?.trim() ?? '';
  if (!value) throw new HttpError(503, `Missing required server configuration: ${name}`);
  return value;
}

const getAdminClient = (): SupabaseClient =>
  createClient(envRequired('SUPABASE_URL'), envRequired('SUPABASE_SERVICE_ROLE_KEY'), {
    auth: { autoRefreshToken: false, persistSession: false },
  });

function getUserClient(bearerToken: string): SupabaseClient {
  const publicKey = Deno.env.get('SUPABASE_ANON_KEY')?.trim() || Deno.env.get('SUPABASE_PUBLISHABLE_KEY')?.trim() || '';
  if (!publicKey) throw new HttpError(503, 'Missing SUPABASE_ANON_KEY or SUPABASE_PUBLISHABLE_KEY.');
  return createClient(envRequired('SUPABASE_URL'), publicKey, {
    auth: { autoRefreshToken: false, persistSession: false },
    global: { headers: { Authorization: `Bearer ${bearerToken}` } },
  });
}

function assertRzpId(value: string, label: string): string {
  const trimmed = value.trim();
  if (!RZP_ID_RE.test(trimmed)) throw new HttpError(400, `Invalid ${label} format.`);
  return trimmed;
}

function assertTestModeKeyId(keyId: string): void {
  if (keyId.startsWith('rzp_live_')) {
    throw new HttpError(503, 'Live Razorpay keys (rzp_live_) are disabled. This Edge Function enforces TEST MODE ONLY.', {
      configured: false, mode: 'live_rejected', keyId: null, testModeOnly: true,
    });
  }
  if (!keyId.startsWith('rzp_test_')) {
    throw new HttpError(503, 'Invalid RAZORPAY_KEY_ID. Only TEST MODE keys starting with rzp_test_ are permitted.', {
      configured: false, mode: 'invalid_key', keyId: null, testModeOnly: true,
    });
  }
}

function getRazorpayKeyPair(): { keyId: string; keySecret: string; mode: 'test' } {
  const keyId = envRequired('RAZORPAY_KEY_ID');
  assertTestModeKeyId(keyId);
  return { keyId, keySecret: envRequired('RAZORPAY_KEY_SECRET'), mode: 'test' };
}

function assertInr(currency: string | null | undefined, context: string, status = 409): 'INR' {
  const norm = String(currency ?? '').trim().toUpperCase();
  if (norm !== CURRENCY) throw new HttpError(status, `Unsupported currency "${norm || 'MISSING'}" for ${context}. Only INR is permitted.`);
  return CURRENCY;
}

async function rzpRequest<T>(path: string, method: 'GET' | 'POST' = 'GET', body?: unknown): Promise<T> {
  const { keyId, keySecret } = getRazorpayKeyPair();
  const res = await fetch(`https://api.razorpay.com/v1/${path}`, {
    method,
    headers: { Authorization: `Basic ${btoa(`${keyId}:${keySecret}`)}`, 'Content-Type': 'application/json' },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    parsed = {};
  }
  if (!res.ok) {
    const desc = (parsed.error as { description?: string } | undefined)?.description;
    throw new HttpError(res.status >= 400 && res.status < 500 ? 400 : 502, desc || `Razorpay request failed (${res.status}).`);
  }
  return parsed as T;
}

async function fetchAllRefunds(paymentId: string): Promise<RzpRefund[]> {
  const out: RzpRefund[] = [];
  for (let page = 0; page < REFUNDS_MAX_PAGES; page++) {
    const res = await rzpRequest<RzpList<RzpRefund>>(
      `payments/${encodeURIComponent(paymentId)}/refunds?count=${REFUNDS_PAGE_SIZE}&skip=${page * REFUNDS_PAGE_SIZE}`,
    );
    const items = Array.isArray(res.items) ? res.items : [];
    out.push(...items);
    if (items.length < REFUNDS_PAGE_SIZE) return out;
  }
  throw new HttpError(502, 'Refund history exceeded pagination safety limit.');
}

async function fetchAuthoritativeRefund(refundId: string, expectedPaymentId: string): Promise<RzpRefund> {
  const ref = await rzpRequest<RzpRefund>(`refunds/${encodeURIComponent(refundId)}`);
  if (ref.id !== refundId) throw new HttpError(409, 'Razorpay refund ID mismatch.');
  if (ref.payment_id !== expectedPaymentId) throw new HttpError(409, 'Razorpay refund payment_id mismatch.');
  assertInr(ref.currency, `Razorpay refund ${refundId}`);
  if (parsePositivePaise(ref.amount) === null) throw new HttpError(502, `Invalid amount on Razorpay refund ${refundId}.`);
  return ref;
}

async function authenticateCustomer(req: Request, adminDb: SupabaseClient): Promise<{ user: User; token: string }> {
  const header = req.headers.get('Authorization') || '';
  if (!/^Bearer\s+/i.test(header)) throw new HttpError(401, 'Customer authentication is required.');
  const token = header.replace(/^Bearer\s+/i, '').trim();
  if (!token) throw new HttpError(401, 'Customer access token is missing.');
  const { data, error } = await adminDb.auth.getUser(token);
  if (error || !data.user) throw new HttpError(401, 'Invalid or expired customer session.');
  return { user: data.user, token };
}

async function authenticateAdmin(req: Request, adminDb: SupabaseClient): Promise<{ user: User; token: string }> {
  const auth = await authenticateCustomer(req, adminDb);
  const { data, error } = await adminDb
    .from('user_roles')
    .select('role')
    .eq('user_id', auth.user.id)
    .eq('role', 'admin')
    .returns<Array<{ role: 'admin' }>>();
  if (error) throw new HttpError(500, 'Unable to verify admin permissions.');
  if (!data || data.length === 0) throw new HttpError(403, 'Admin authorization is required.');
  return auth;
}

async function findOrder(
  adminDb: SupabaseClient,
  column: 'id' | 'razorpay_order_id' | 'razorpay_payment_id',
  value: string,
): Promise<OrderRow | null> {
  const { data, error } = await adminDb.from('customer_orders').select(ORDER_COLS).eq(column, value).maybeSingle<OrderRow>();
  if (error) throw new HttpError(500, error.message);
  return data;
}

async function readOrderSnap(adminDb: SupabaseClient, orderId: string): Promise<OrderSnap | null> {
  const { data, error } = await adminDb
    .from('customer_orders')
    .select('id, status, payment_status')
    .eq('id', orderId)
    .maybeSingle<OrderSnap>();
  if (error) throw new HttpError(500, `Unable to re-read order state: ${error.message}`);
  return data;
}

// Pre-insert SELECT -> INSERT deduplicates sequential retries (using canonical marker or exact status+note)
// without schema changes, but cannot eliminate races between simultaneous concurrent requests.
async function recordTrackingOnce(
  adminDb: SupabaseClient,
  orderId: string,
  status: CustomerOrderStatus,
  note: string,
  dedupMarker?: string,
): Promise<void> {
  const cleanNote = note.replace(/\s+/g, ' ').trim();
  const marker = dedupMarker?.trim() || '';
  const finalNote = marker && !cleanNote.includes(marker) ? `${cleanNote} ${marker}` : cleanNote;

  let lookup = adminDb.from('customer_order_tracking_events').select('id').eq('order_id', orderId).limit(1);
  lookup = marker
    ? lookup.ilike('note', `%${escapeLike(marker)}%`)
    : lookup.eq('status', status).eq('note', finalNote);

  const { data: existing, error: lookupErr } = await lookup.returns<Array<{ id: string }>>();
  if (lookupErr) throw new HttpError(500, `Tracking idempotency check failed: ${lookupErr.message}`);
  if (existing && existing.length > 0) return;

  const { data, error } = await adminDb
    .from('customer_order_tracking_events')
    .insert({ order_id: orderId, status, note: finalNote })
    .select('id')
    .maybeSingle<{ id: string }>();
  if (error || !data) throw new HttpError(500, `Failed to record tracking event: ${error?.message || '0 rows inserted'}`);
}

async function recordNotificationOnce(
  adminDb: SupabaseClient,
  p: { customerId: string; orderId: string; type: NotificationType; title: string; message: string; refId?: string },
): Promise<void> {
  let query = adminDb
    .from('customer_notifications')
    .select('id')
    .eq('customer_id', p.customerId)
    .eq('order_id', p.orderId)
    .eq('notification_type', p.type)
    .eq('title', p.title)
    .limit(1);
  query = p.refId ? query.ilike('message', `%${escapeLike(`(Ref: ${p.refId})`)}%`) : query.eq('message', p.message);
  const { data: existing, error: lookupErr } = await query.returns<Array<{ id: string }>>();
  if (lookupErr) throw new HttpError(500, `Notification idempotency check failed: ${lookupErr.message}`);
  if (existing && existing.length > 0) return;

  const { data, error } = await adminDb
    .from('customer_notifications')
    .insert({ customer_id: p.customerId, order_id: p.orderId, notification_type: p.type, title: p.title, message: p.message })
    .select('id')
    .maybeSingle<{ id: string }>();
  if (error || !data) throw new HttpError(500, `Failed to record notification: ${error?.message || '0 rows inserted'}`);
}

async function inspectOrderPaymentFailure(params: {
  order: OrderRow;
  rpOrderId: string;
  requestedPaymentId?: string;
}): Promise<FailureInspection> {
  const { order, rpOrderId, requestedPaymentId } = params;
  const expectedPaise = toPaise(order.total);
  if (!Number.isSafeInteger(expectedPaise) || expectedPaise <= 0) throw new HttpError(400, 'Order total is invalid.');

  const rpOrder = await rzpRequest<RzpOrder>(`orders/${encodeURIComponent(rpOrderId)}`);
  if (rpOrder.id !== rpOrderId) throw new HttpError(409, 'Razorpay order ID mismatch.');
  assertInr(rpOrder.currency, 'Razorpay order');
  if (Number(rpOrder.amount) !== expectedPaise) {
    throw new HttpError(409, 'Razorpay order amount does not match the database order total.');
  }
  if (normStatus(rpOrder.status) === 'paid') {
    return { outcome: 'unverified', reason: 'Razorpay order status is "paid"; complete failure could not be established.' };
  }

  const listRes = await rzpRequest<RzpList<RzpPayment>>(
    `orders/${encodeURIComponent(rpOrderId)}/payments?count=${ORDER_PAYMENTS_PAGE_SIZE}&skip=0`,
  );
  if (!Array.isArray(listRes.items)) {
    return { outcome: 'unverified', reason: 'Razorpay returned an invalid payment-attempts response.' };
  }
  const attempts = listRes.items;
  if (attempts.length >= ORDER_PAYMENTS_PAGE_SIZE) {
    return { outcome: 'unverified', reason: 'Payment-attempt list reached the page limit; complete state could not be established.' };
  }
  if (typeof listRes.count === 'number' && listRes.count !== attempts.length) {
    return { outcome: 'unverified', reason: 'Razorpay payment-attempt count did not match returned items; complete state could not be established.' };
  }
  if (attempts.some((p) => p.order_id && p.order_id !== rpOrderId)) {
    throw new HttpError(409, 'Payment-attempt list contains an entry for a different order.');
  }

  const paymentIdToFetch = requestedPaymentId || order.razorpay_payment_id || '';
  let targetPayment: RzpPayment | null = null;

  if (paymentIdToFetch) {
    const validId = assertRzpId(paymentIdToFetch, 'razorpay_payment_id');
    targetPayment = await rzpRequest<RzpPayment>(`payments/${encodeURIComponent(validId)}`);
    if (targetPayment.id !== validId) throw new HttpError(409, 'Razorpay payment ID mismatch.');
    if (targetPayment.order_id !== rpOrderId) throw new HttpError(409, 'Payment does not belong to this order.');
    assertInr(targetPayment.currency, 'Razorpay payment');
    if (parsePositivePaise(targetPayment.amount) !== expectedPaise) {
      throw new HttpError(409, 'Payment amount does not match the database order total.');
    }
    const targetStatus = normStatus(targetPayment.status);
    if (ACTIVE_PAY_STATUSES.has(targetStatus)) return { outcome: 'blocked_active', payment: targetPayment };
    if (targetStatus !== 'failed') return { outcome: 'in_flight', payment: targetPayment };
  }

  const active = attempts.find((p) => ACTIVE_PAY_STATUSES.has(normStatus(p.status)));
  if (active) return { outcome: 'blocked_active', payment: active };
  const nonFailed = attempts.find((p) => normStatus(p.status) !== 'failed');
  if (nonFailed) return { outcome: 'in_flight', payment: nonFailed };

  const failedPayment = targetPayment
    ?? attempts.sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0))[0]
    ?? null;

  if (!failedPayment) return { outcome: 'unverified', reason: 'No failed payment was confirmed by Razorpay.' };
  if (failedPayment.order_id !== rpOrderId) throw new HttpError(409, 'Failed payment order ID mismatch.');
  assertInr(failedPayment.currency, 'failed Razorpay payment');
  if (parsePositivePaise(failedPayment.amount) !== expectedPaise) {
    throw new HttpError(409, 'Failed payment amount does not match the database order total.');
  }
  return { outcome: 'confirmed_failed', payment: failedPayment };
}

async function createAndAttachRzpOrder(params: {
  adminDb: SupabaseClient; order: OrderRow; customerId: string; amountPaise: number; keyId: string; mode: 'test';
}) {
  const { adminDb, order, customerId, amountPaise, keyId, mode } = params;
  let rpOrder: RzpOrder;
  try {
    rpOrder = await rzpRequest<RzpOrder>('orders', 'POST', {
      amount: amountPaise,
      currency: CURRENCY,
      receipt: `jf_${order.id.replace(/-/g, '').slice(0, 20)}`,
      notes: { brand: 'Jayamma Fashions', customer_order_id: order.id, customer_id: customerId },
    });
  } catch (err) {
    try {
      await recordTrackingOnce(
        adminDb, order.id, order.status,
        'Razorpay order initialization failed. Customer may retry payment.',
        `[init_fail:${order.id}:${amountPaise}]`,
      );
    } catch (trackErr) {
      console.warn('[razorpay-payment] Init failure tracking error:', trackErr instanceof Error ? trackErr.message : 'unknown');
    }
    throw new HttpError(502, err instanceof Error ? err.message : 'Razorpay order creation failed.', {
      orderId: order.id, retryable: true,
    });
  }

  const newRpOrderId = assertRzpId(String(rpOrder.id ?? ''), 'razorpay_order_id');
  assertInr(rpOrder.currency, 'created Razorpay order', 502);
  if (Number(rpOrder.amount) !== amountPaise) {
    throw new HttpError(502, 'Razorpay returned an unexpected order amount.', { orderId: order.id });
  }

  const { data: updated, error } = await adminDb
    .from('customer_orders')
    .update({ razorpay_order_id: newRpOrderId })
    .eq('id', order.id)
    .eq('customer_id', customerId)
    .is('razorpay_order_id', null)
    .neq('status', 'cancelled')
    .in('payment_status', ['pending', 'failed'])
    .select('id')
    .maybeSingle<{ id: string }>();
  if (error) throw new HttpError(error.code === '23505' ? 409 : 500, error.code === '23505' ? 'Razorpay order ID conflict.' : error.message, { orderId: order.id });
  if (!updated) throw new HttpError(409, 'Order already has a Razorpay order reference or changed concurrently.', { orderId: order.id });

  return {
    orderId: order.id, razorpayOrderId: newRpOrderId, amount: rpOrder.amount, amountPaise: rpOrder.amount,
    currency: CURRENCY, subtotal: order.subtotal, shippingFee: order.shipping_fee, total: order.total, keyId, mode,
  };
}

function handleConfig() {
  const keyId = Deno.env.get('RAZORPAY_KEY_ID')?.trim() ?? '';
  const keySecret = Deno.env.get('RAZORPAY_KEY_SECRET')?.trim() ?? '';
  if (!keyId || !keySecret) {
    return { configured: false, mode: 'unconfigured', testModeOnly: true, refundsEnabled: false, keyId: null, currency: CURRENCY, merchantName: 'Jayamma Fashions' };
  }
  assertTestModeKeyId(keyId);
  return { configured: true, mode: 'test', testModeOnly: true, refundsEnabled: false, keyId, currency: CURRENCY, merchantName: 'Jayamma Fashions' };
}

async function handleCreateOrder(req: Request, body: Record<string, unknown>, adminDb: SupabaseClient) {
  const { user, token } = await authenticateCustomer(req, adminDb);
  const { keyId, mode } = getRazorpayKeyPair();
  const existingOrderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';

  if (existingOrderId) {
    if (!UUID_RE.test(existingOrderId)) throw new HttpError(400, 'Invalid orderId format.');
    const order = await findOrder(adminDb, 'id', existingOrderId);
    if (!order) throw new HttpError(404, 'Order not found.');
    if (order.customer_id !== user.id) throw new HttpError(403, 'Not authorized for this order.');
    if (isClosedOrder(order)) throw new HttpError(409, 'Cancelled or refunded orders cannot accept payment.');
    if (order.payment_status === 'paid') throw new HttpError(409, 'This order has already been paid.');
    assertInr(order.currency, 'existing order');
    const amountPaise = toPaise(order.total);
    if (!Number.isSafeInteger(amountPaise) || amountPaise <= 0) throw new HttpError(400, 'Invalid order total.');

    if (order.razorpay_order_id) {
      const rpOrderId = assertRzpId(order.razorpay_order_id, 'razorpay_order_id');
      const existing = await rzpRequest<RzpOrder>(`orders/${encodeURIComponent(rpOrderId)}`);
      assertInr(existing.currency, 'existing Razorpay order');
      if (Number(existing.amount) !== amountPaise) {
        throw new HttpError(409, 'Existing Razorpay order amount mismatches database order total.', { orderId: order.id, razorpayOrderId: rpOrderId });
      }
      if (existing.status === 'paid') {
        throw new HttpError(409, 'Payment is already captured for this order; please verify.', { orderId: order.id, razorpayOrderId: rpOrderId });
      }
      if (!REUSABLE_RZP_STATUSES.has(existing.status)) {
        throw new HttpError(409, `Existing Razorpay order status "${existing.status}" requires manual reconciliation.`, { orderId: order.id, razorpayOrderId: rpOrderId });
      }
      return {
        orderId: order.id, razorpayOrderId: existing.id, amount: existing.amount, amountPaise: existing.amount,
        currency: CURRENCY, subtotal: order.subtotal, shippingFee: order.shipping_fee, total: order.total, keyId, mode, reused: true,
      };
    }
    return createAndAttachRzpOrder({ adminDb, order, customerId: user.id, amountPaise, keyId, mode });
  }

  const addressId = typeof body.addressId === 'string' ? body.addressId.trim() : '';
  const rawItems = Array.isArray(body.items) ? body.items : [];
  if (!UUID_RE.test(addressId)) throw new HttpError(400, 'A valid delivery addressId (UUID) is required.');
  if (rawItems.length < 1 || rawItems.length > 50) throw new HttpError(400, 'Bag must contain 1 to 50 items.');

  const { data: addr, error: addrErr } = await adminDb
    .from('customer_addresses')
    .select('id, customer_id')
    .eq('id', addressId)
    .eq('customer_id', user.id)
    .maybeSingle<{ id: string; customer_id: string }>();
  if (addrErr) throw new HttpError(500, addrErr.message);
  if (!addr) throw new HttpError(404, 'Delivery address not found for your account.');

  const aggregated = new Map<string, number>();
  for (const item of rawItems) {
    if (!item || typeof item !== 'object') throw new HttpError(400, 'Invalid bag item.');
    const rec = item as Record<string, unknown>;
    const variantId = String(rec.variant_id ?? rec.variantId ?? '').trim();
    const qty = Number(rec.quantity ?? rec.qty);
    if (!UUID_RE.test(variantId) || !Number.isInteger(qty) || qty < 1 || qty > 99) {
      throw new HttpError(400, 'Each item requires a valid variant UUID and integer quantity 1–99.');
    }
    const nextQty = (aggregated.get(variantId) || 0) + qty;
    if (nextQty > 99) throw new HttpError(400, 'Quantity per variant cannot exceed 99.');
    aggregated.set(variantId, nextQty);
  }

  const variantIds = Array.from(aggregated.keys());
  const { data: variants, error: varErr } = await adminDb
    .from('product_variants')
    .select('id')
    .in('id', variantIds)
    .returns<Array<{ id: string }>>();
  if (varErr) throw new HttpError(500, varErr.message);
  if (!variants || variants.length !== variantIds.length) throw new HttpError(400, 'Selected variant not found.');

  // Matches create_secure_customer_order jsonb_to_recordset(p_items) AS x(variant_id UUID, quantity INTEGER)
  const rpcItems = variantIds.map((vid) => ({ variant_id: vid, quantity: aggregated.get(vid)! }));

  const { data: rpcResult, error: rpcErr } = await getUserClient(token).rpc('create_secure_customer_order', {
    p_address_id: addressId,
    p_items: rpcItems,
  });
  if (rpcErr) throw new HttpError(400, rpcErr.message || 'Could not create secure customer order.');
  if (typeof rpcResult !== 'string' || !UUID_RE.test(rpcResult.trim())) {
    throw new HttpError(500, 'create_secure_customer_order did not return a valid UUID.');
  }

  const createdOrder = await findOrder(adminDb, 'id', rpcResult.trim());
  if (!createdOrder) throw new HttpError(500, 'Created order could not be retrieved.');
  if (createdOrder.customer_id !== user.id) throw new HttpError(403, 'Order ownership verification failed.');
  if (isClosedOrder(createdOrder)) throw new HttpError(409, 'Order was cancelled before payment could be initialized.');
  assertInr(createdOrder.currency, 'created order');

  const amountPaise = toPaise(createdOrder.total);
  if (!Number.isSafeInteger(amountPaise) || amountPaise <= 0) {
    throw new HttpError(400, 'Computed order total must be positive.', { orderId: createdOrder.id });
  }
  return createAndAttachRzpOrder({ adminDb, order: createdOrder, customerId: user.id, amountPaise, keyId, mode });
}

async function confirmCapturedPayment(params: {
  adminDb: SupabaseClient; order: OrderRow; rpOrderId: string; paymentId: string;
  source: 'verify-payment' | 'webhook'; dedupMarker: string;
}): Promise<{ alreadyVerified: boolean; updatedOrder: OrderRow }> {
  const { adminDb, order, rpOrderId, paymentId, source, dedupMarker } = params;

  if (isClosedOrder(order)) {
    await recordTrackingOnce(adminDb, order.id, order.status, `Blocked ${source} confirmation for ${order.status}/${order.payment_status} order (${paymentId}). Manual refund review required.`, `[blocked:${paymentId}]`);
    await recordNotificationOnce(adminDb, {
      customerId: order.customer_id, orderId: order.id, type: 'payment_update',
      title: 'Payment received on cancelled order',
      message: `Order ${order.id.slice(0, 8)} is already ${order.status}. Payment was not confirmed and requires review (Ref: ${paymentId}).`,
      refId: paymentId,
    });
    throw new HttpError(409, 'Order is already cancelled or refunded and cannot be confirmed.');
  }

  assertInr(order.currency, 'customer order');
  const expectedPaise = toPaise(order.total);
  let payment = await rzpRequest<RzpPayment>(`payments/${encodeURIComponent(paymentId)}`);
  assertInr(payment.currency, 'Razorpay payment', 400);
  if (payment.order_id !== rpOrderId || parsePositivePaise(payment.amount) !== expectedPaise) {
    throw new HttpError(400, 'Razorpay payment order ID or amount does not match the order total.');
  }

  if (payment.status === 'authorized' && source === 'verify-payment') {
    await rzpRequest(`payments/${encodeURIComponent(paymentId)}/capture`, 'POST', { amount: expectedPaise, currency: CURRENCY });
    payment = await rzpRequest<RzpPayment>(`payments/${encodeURIComponent(paymentId)}`);
    assertInr(payment.currency, 'captured Razorpay payment', 400);
    if (payment.order_id !== rpOrderId || parsePositivePaise(payment.amount) !== expectedPaise) {
      throw new HttpError(400, 'Captured Razorpay payment failed re-verification.');
    }
  }

  if (payment.status !== 'captured') throw new HttpError(409, `Payment status is "${payment.status}", not captured.`);

  if (order.payment_status === 'paid') {
    if (order.razorpay_payment_id && order.razorpay_payment_id !== paymentId) {
      throw new HttpError(409, 'A different Razorpay payment is already linked to this order.');
    }
    await recordTrackingOnce(adminDb, order.id, order.status, `Duplicate ${source} confirmation ignored (${paymentId}).`, dedupMarker);
    return { alreadyVerified: true, updatedOrder: order };
  }

  const nextStatus: CustomerOrderStatus = order.status === 'placed' ? 'confirmed' : order.status;
  const { data: updated, error } = await adminDb
    .from('customer_orders')
    .update({ payment_status: 'paid', status: nextStatus, razorpay_payment_id: paymentId, payment_verified_at: new Date().toISOString() })
    .eq('id', order.id)
    .eq('razorpay_order_id', rpOrderId)
    .in('payment_status', ['pending', 'failed'])
    .neq('status', 'cancelled')
    .select(ORDER_COLS)
    .maybeSingle<OrderRow>();
  if (error) throw new HttpError(error.code === '23505' ? 409 : 500, error.code === '23505' ? 'Payment ID already linked.' : error.message);

  if (!updated) {
    const latest = await findOrder(adminDb, 'id', order.id);
    if (!latest) throw new HttpError(404, 'Order no longer exists.');
    if (isClosedOrder(latest)) throw new HttpError(409, 'Order was cancelled or refunded concurrently.');
    if (latest.payment_status === 'paid' && latest.razorpay_payment_id === paymentId) return { alreadyVerified: true, updatedOrder: latest };
    throw new HttpError(409, 'Order state changed concurrently.');
  }

  await recordTrackingOnce(adminDb, updated.id, updated.status, `Payment verified via ${source} (${paymentId}${payment.method ? ` · ${payment.method.toUpperCase()}` : ''}).`, `[paid:${paymentId}]`);
  await recordNotificationOnce(adminDb, {
    customerId: updated.customer_id, orderId: updated.id, type: 'payment_update',
    title: 'Payment confirmed',
    message: `Your payment of ${fmtInr(expectedPaise)} for order ${updated.id.slice(0, 8)} has been confirmed (Ref: ${paymentId}).`,
    refId: paymentId,
  });
  return { alreadyVerified: false, updatedOrder: updated };
}

async function handleVerifyPayment(req: Request, body: Record<string, unknown>, adminDb: SupabaseClient) {
  const { user } = await authenticateCustomer(req, adminDb);
  const { keySecret } = getRazorpayKeyPair();
  const orderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';
  const rpOrderId = assertRzpId(String(body.razorpay_order_id ?? ''), 'razorpay_order_id');
  const paymentId = assertRzpId(String(body.razorpay_payment_id ?? ''), 'razorpay_payment_id');
  const signature = String(body.razorpay_signature ?? '').trim();

  if (!signature || !HEX_SHA256_RE.test(signature)) throw new HttpError(400, 'Missing or malformed razorpay_signature.');
  if (orderId && !UUID_RE.test(orderId)) throw new HttpError(400, 'Invalid orderId format.');
  if (!safeTimingEqual(await hmacSha256Hex(keySecret, `${rpOrderId}|${paymentId}`), signature.toLowerCase())) {
    throw new HttpError(400, 'Razorpay payment signature verification failed.');
  }

  const order = await findOrder(adminDb, 'razorpay_order_id', rpOrderId);
  if (!order) throw new HttpError(404, 'Order not found for this Razorpay order.');
  if (order.customer_id !== user.id) throw new HttpError(403, 'Not authorized to verify this order.');
  if (orderId && order.id !== orderId) throw new HttpError(400, 'Payment does not match the specified order.');

  const result = await confirmCapturedPayment({ adminDb, order, rpOrderId, paymentId, source: 'verify-payment', dedupMarker: `[verify:${paymentId}]` });
  return {
    verified: true, alreadyVerified: result.alreadyVerified, orderId: result.updatedOrder.id,
    status: result.updatedOrder.status, paymentStatus: result.updatedOrder.payment_status,
    currency: CURRENCY, razorpayPaymentId: result.updatedOrder.razorpay_payment_id,
    paymentVerifiedAt: result.updatedOrder.payment_verified_at,
  };
}

async function handleMarkFailed(req: Request, body: Record<string, unknown>, adminDb: SupabaseClient) {
  const { user } = await authenticateCustomer(req, adminDb);
  const orderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';
  if (!UUID_RE.test(orderId)) throw new HttpError(400, 'A valid orderId (UUID) is required.');
  const requestedPaymentId = typeof body.razorpay_payment_id === 'string' && body.razorpay_payment_id.trim()
    ? assertRzpId(body.razorpay_payment_id, 'razorpay_payment_id') : '';
  const requestedRpOrderId = typeof body.razorpay_order_id === 'string' && body.razorpay_order_id.trim()
    ? assertRzpId(body.razorpay_order_id, 'razorpay_order_id') : '';

  const order = await findOrder(adminDb, 'id', orderId);
  if (!order) throw new HttpError(404, 'Order not found.');
  if (order.customer_id !== user.id) throw new HttpError(403, 'Not authorized to update this order.');
  if (order.payment_status === 'paid' || isClosedOrder(order)) {
    return { updated: false, verified: true, status: order.status, paymentStatus: order.payment_status };
  }
  if (body.cancelOrder) throw new HttpError(501, 'Atomic order cancellation requires a verified database RPC and is disabled here.');
  if (body.cancelledByUser) return { updated: false, verified: false, status: order.status, paymentStatus: order.payment_status, retryable: true };

  getRazorpayKeyPair();
  assertInr(order.currency, 'customer order');
  if (!order.razorpay_order_id) return { updated: false, verified: false, status: order.status, paymentStatus: order.payment_status, retryable: true };
  const rpOrderId = assertRzpId(order.razorpay_order_id, 'razorpay_order_id');
  if (requestedRpOrderId && requestedRpOrderId !== rpOrderId) throw new HttpError(400, 'Provided razorpay_order_id does not match this order.');

  let inspection: FailureInspection;
  try {
    inspection = await inspectOrderPaymentFailure({ order, rpOrderId, requestedPaymentId });
  } catch (err) {
    if (err instanceof HttpError && (err.status === 400 || err.status === 409)) throw err;
    return { updated: false, verified: false, status: order.status, paymentStatus: order.payment_status, retryable: true, message: 'Razorpay payment state could not be verified; order left unchanged.' };
  }

  if (inspection.outcome === 'blocked_active') {
    throw new HttpError(409, `Razorpay shows payment ${inspection.payment.id} with status "${inspection.payment.status}"; order cannot be marked failed.`);
  }
  if (inspection.outcome !== 'confirmed_failed') {
    return {
      updated: false, verified: false, status: order.status, paymentStatus: order.payment_status, retryable: true,
      message: inspection.outcome === 'in_flight' ? 'A payment attempt is still in progress.' : inspection.reason,
    };
  }

  const { data: failedRow, error: failErr } = await adminDb
    .from('customer_orders')
    .update({ payment_status: 'failed' })
    .eq('id', order.id)
    .eq('customer_id', user.id)
    .eq('razorpay_order_id', rpOrderId)
    .eq('payment_status', 'pending')
    .neq('status', 'cancelled')
    .select('id, status, payment_status')
    .maybeSingle<OrderSnap>();
  if (failErr) throw new HttpError(500, failErr.message);

  if (!failedRow) {
    const latest = await readOrderSnap(adminDb, order.id);
    return {
      updated: false, verified: true, status: latest?.status ?? order.status,
      paymentStatus: latest?.payment_status ?? order.payment_status,
      retryable: latest !== null && latest.status !== 'cancelled' && latest.payment_status !== 'paid' && latest.payment_status !== 'refunded',
    };
  }

  const detail = String(inspection.payment.error_description || 'Payment failed at Razorpay.').trim().slice(0, 280);
  await recordTrackingOnce(adminDb, failedRow.id, failedRow.status, `${detail} Customer may retry.`, `[failed:${inspection.payment.id}]`);
  await recordNotificationOnce(adminDb, {
    customerId: order.customer_id, orderId: failedRow.id, type: 'payment_update',
    title: 'Payment failed',
    message: `${detail} You can retry from your order page (Ref: ${inspection.payment.id}).`,
    refId: inspection.payment.id,
  });
  return { updated: true, verified: true, status: failedRow.status, paymentStatus: failedRow.payment_status, razorpayPaymentId: inspection.payment.id, retryable: true };
}

async function claimWebhookEvent(
  adminDb: SupabaseClient,
  p: { eventId: string; eventType: string; payloadHash: string },
): Promise<'claimed' | 'duplicate_processed' | 'in_progress'> {
  const nowIso = new Date().toISOString();
  const { error: insertErr } = await adminDb.from('razorpay_webhook_events').insert({
    event_id: p.eventId, event_type: p.eventType, payload_hash: p.payloadHash,
    processing_status: 'processing', received_at: nowIso, processed_at: null, error_message: null,
  });
  if (!insertErr) return 'claimed';
  if (insertErr.code !== '23505') throw new HttpError(500, `Failed to record webhook event: ${insertErr.message}`);

  const { data: existing, error: readErr } = await adminDb
    .from('razorpay_webhook_events')
    .select('event_id, event_type, payload_hash, processing_status, received_at, processed_at, error_message')
    .eq('event_id', p.eventId)
    .maybeSingle<WebhookRow>();
  if (readErr || !existing) throw new HttpError(500, readErr?.message || 'Unable to inspect webhook event.');
  if (existing.payload_hash && existing.payload_hash !== p.payloadHash) {
    throw new HttpError(409, 'Webhook event_id already received with a different payload hash.');
  }
  if (existing.processing_status === 'processed' || existing.processing_status === 'ignored') return 'duplicate_processed';

  const receivedMs = Date.parse(existing.received_at);
  const stale = existing.processing_status === 'processing' && Number.isFinite(receivedMs) && Date.now() - receivedMs > STALE_WEBHOOK_MS;
  if (existing.processing_status !== 'failed' && !stale) return 'in_progress';

  const { data: reclaimed, error: reclaimErr } = await adminDb
    .from('razorpay_webhook_events')
    .update({ processing_status: 'processing', received_at: nowIso, error_message: null })
    .eq('event_id', p.eventId)
    .eq('processing_status', existing.processing_status)
    .eq('received_at', existing.received_at)
    .select('event_id')
    .maybeSingle<{ event_id: string }>();
  if (reclaimErr) throw new HttpError(500, `Failed to reclaim webhook event: ${reclaimErr.message}`);
  return reclaimed ? 'claimed' : 'in_progress';
}

async function finalizeWebhookEvent(
  adminDb: SupabaseClient,
  eventId: string,
  status: 'processed' | 'ignored' | 'failed',
  errorMessage: string | null = null,
): Promise<void> {
  const { data, error } = await adminDb
    .from('razorpay_webhook_events')
    .update({
      processing_status: status,
      ...(status === 'failed' ? {} : { processed_at: new Date().toISOString() }),
      error_message: errorMessage ? errorMessage.slice(0, 1000) : null,
    })
    .eq('event_id', eventId)
    .eq('processing_status', 'processing')
    .select('event_id')
    .maybeSingle<{ event_id: string }>();
  if (error) throw new HttpError(500, `Failed to finalize webhook event ${eventId}: ${error.message}`);
  if (!data) throw new HttpError(500, `Webhook event finalization affected 0 rows for "${eventId}".`);
}

async function resolveOrderForRefund(
  adminDb: SupabaseClient,
  paymentId: string,
): Promise<{ order: OrderRow; livePayment: RzpPayment | null; outOfOrder: boolean } | null> {
  const direct = await findOrder(adminDb, 'razorpay_payment_id', paymentId);
  if (direct) return { order: direct, livePayment: null, outOfOrder: false };

  const livePayment = await rzpRequest<RzpPayment>(`payments/${encodeURIComponent(paymentId)}`);
  if (livePayment.id !== paymentId) throw new HttpError(409, 'Fetched payment ID does not match refund payment_id.');
  assertInr(livePayment.currency, 'Razorpay payment');
  if (!livePayment.order_id) return null;

  const byOrder = await findOrder(adminDb, 'razorpay_order_id', assertRzpId(livePayment.order_id, 'razorpay_order_id'));
  if (!byOrder) return null;
  if (byOrder.razorpay_payment_id && byOrder.razorpay_payment_id !== paymentId) {
    throw new HttpError(409, 'Refund payment ID conflicts with a different payment linked to this order.');
  }
  return { order: byOrder, livePayment, outOfOrder: true };
}

async function handleRefundWebhook(p: {
  adminDb: SupabaseClient; eventId: string;
  eventType: 'refund.created' | 'refund.failed' | 'refund.processed';
  refundEntity: RzpRefund | undefined; dedupMarker: string;
}) {
  const { adminDb, eventId, eventType, refundEntity, dedupMarker } = p;
  const paymentId = String(refundEntity?.payment_id ?? '').trim();
  const refundId = refundEntity?.id ? assertRzpId(String(refundEntity.id), 'refund_id') : '';
  if (!paymentId) {
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', 'Missing payment_id in refund payload.');
    return { received: true, ignored: true, eventId };
  }
  assertRzpId(paymentId, 'razorpay_payment_id');
  if (refundEntity?.currency !== undefined) assertInr(refundEntity.currency, 'refund webhook payload', 400);

  const resolved = await resolveOrderForRefund(adminDb, paymentId);
  if (!resolved) {
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `No matching order for payment ${paymentId}.`);
    return { received: true, unmatched: true, eventId };
  }
  const { order, outOfOrder } = resolved;
  assertInr(order.currency, 'customer order');
  if (!refundId) {
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Missing refund id in ${eventType} payload.`);
    return { received: true, ignored: true, orderId: order.id, eventId };
  }

  let liveRefund: RzpRefund;
  if (eventType === 'refund.processed') {
    liveRefund = await fetchAuthoritativeRefund(refundId, paymentId);
  } else {
    try {
      liveRefund = await fetchAuthoritativeRefund(refundId, paymentId);
    } catch (err) {
      if (err instanceof HttpError && err.status === 409) throw err;
      await recordTrackingOnce(adminDb, order.id, order.status, `Received ${eventType} (${refundId})${outOfOrder ? ' [out-of-order]' : ''}, but Razorpay verification was unavailable. No amount recorded and no notification sent.`, `[refund_unverified:${eventType}:${refundId}]`);
      await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Could not verify ${eventType} for ${refundId}.`);
      return { received: true, ignored: true, amountVerified: false, notificationSent: false, orderId: order.id, refundId, eventId };
    }
  }

  const liveAmountPaise = parsePositivePaise(liveRefund.amount)!;
  const liveStatus = normStatus(liveRefund.status);

  if (eventType === 'refund.created' || eventType === 'refund.failed') {
    const matches = eventType === 'refund.created' ? liveStatus === 'pending' || liveStatus === 'created' : liveStatus === 'failed';
    if (!matches) {
      await recordTrackingOnce(adminDb, order.id, order.status, `Ignored ${eventType} for refund ${refundId} because authoritative Razorpay status is "${liveStatus || 'unknown'}".`, `[refund_mismatch:${eventType}:${refundId}:${liveStatus || 'unknown'}]`);
      await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Status "${liveStatus}" contradicts ${eventType}.`);
      return { received: true, ignored: true, contradictsEvent: true, authoritativeStatus: liveStatus, notificationSent: false, orderId: order.id, refundId, eventId };
    }
    const isCreated = eventType === 'refund.created';
    const refundMarker = isCreated ? `[refund_created:${refundId}]` : `[refund_failed:${refundId}]`;
    await recordTrackingOnce(adminDb, order.id, order.status, `Razorpay refund ${isCreated ? 'initiated (pending)' : 'failed'} (${refundId}) for ${fmtInr(liveAmountPaise)}${outOfOrder ? ' [out-of-order]' : ''}. Order remains "${order.payment_status}".`, refundMarker);
    await recordNotificationOnce(adminDb, {
      customerId: order.customer_id, orderId: order.id, type: 'payment_update',
      title: isCreated ? 'Refund initiated' : 'Refund failed',
      message: isCreated
        ? `A refund of ${fmtInr(liveAmountPaise)} has been initiated and is awaiting processing (Ref: ${refundId}).`
        : `A refund of ${fmtInr(liveAmountPaise)} could not be completed by Razorpay (Ref: ${refundId}).`,
      refId: refundId,
    });
    await finalizeWebhookEvent(adminDb, eventId, 'processed');
    return { received: true, orderId: order.id, refundId, authoritativeStatus: liveStatus, amountVerified: true, outOfOrder, paymentStatus: order.payment_status, eventId };
  }

  if (refundEntity?.amount !== undefined && parsePositivePaise(refundEntity.amount) !== liveAmountPaise) {
    throw new HttpError(409, `Webhook refund amount for ${refundId} mismatches authoritative Razorpay refund.`);
  }
  if (liveStatus !== 'processed') {
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Refund ${refundId} status is "${liveStatus}", not "processed".`);
    return { received: true, ignored: true, authoritativeStatus: liveStatus, orderId: order.id, refundId, eventId };
  }

  const livePayment = resolved.livePayment ?? (await rzpRequest<RzpPayment>(`payments/${encodeURIComponent(paymentId)}`));
  assertInr(livePayment.currency, 'Razorpay payment');
  if (livePayment.id !== paymentId) throw new HttpError(409, 'Fetched payment ID does not match refund payment_id.');
  if (order.razorpay_order_id && livePayment.order_id && livePayment.order_id !== order.razorpay_order_id) {
    throw new HttpError(409, 'Refund payment does not match order Razorpay order ID.');
  }
  const livePayStatus = normStatus(livePayment.status);
  if (livePayStatus !== 'captured' && livePayStatus !== 'refunded') {
    throw new HttpError(409, `Payment ${paymentId} has unexpected status "${livePayStatus}" for a processed refund.`);
  }
  const paymentAmountPaise = parsePositivePaise(livePayment.amount);
  if (paymentAmountPaise === null || paymentAmountPaise !== toPaise(order.total)) {
    throw new HttpError(409, 'Razorpay payment amount does not match the database order total.');
  }

  const processedById = new Map<string, number>([[liveRefund.id, liveAmountPaise]]);
  for (const r of await fetchAllRefunds(paymentId)) {
    if (normStatus(r.status) !== 'processed' || !r.id) continue;
    if (r.payment_id && r.payment_id !== paymentId) throw new HttpError(409, `Refund ${r.id} payment_id mismatch.`);
    assertInr(r.currency, `Razorpay refund ${r.id}`);
    const amt = parsePositivePaise(r.amount);
    if (amt === null) throw new HttpError(502, `Processed refund ${r.id} has an invalid amount.`);
    processedById.set(r.id, amt);
  }
  let processedPaise = 0;
  for (const amt of processedById.values()) processedPaise += amt;

  if (processedPaise > paymentAmountPaise) {
    throw new HttpError(
      409,
      `Refund reconciliation error for payment ${paymentId}: verified processed refunds (${fmtInr(processedPaise)}) exceed payment amount (${fmtInr(paymentAmountPaise)}).`,
    );
  }

  if (processedPaise < paymentAmountPaise) {
    if (livePayStatus === 'refunded') {
      throw new HttpError(
        409,
        `Refund reconciliation error for payment ${paymentId}: Razorpay reports payment status "refunded", but verified processed refunds (${fmtInr(processedPaise)}) are less than the payment amount (${fmtInr(paymentAmountPaise)}).`,
      );
    }
    let effStatus = order.status;
    let effPayStatus = order.payment_status;
    if (
      outOfOrder &&
      livePayStatus === 'captured' &&
      (order.payment_status === 'pending' || order.payment_status === 'failed') &&
      order.status !== 'cancelled'
    ) {
      const nextStatus: CustomerOrderStatus = order.status === 'placed' ? 'confirmed' : order.status;
      const { data: rec, error: recErr } = await adminDb
        .from('customer_orders')
        .update({ payment_status: 'paid', status: nextStatus, razorpay_payment_id: paymentId, payment_verified_at: new Date().toISOString() })
        .eq('id', order.id)
        .eq('razorpay_order_id', livePayment.order_id)
        .is('razorpay_payment_id', null)
        .in('payment_status', ['pending', 'failed'])
        .neq('status', 'cancelled')
        .select('id, status, payment_status')
        .maybeSingle<OrderSnap>();
      if (recErr) throw new HttpError(recErr.code === '23505' ? 409 : 500, recErr.message);
      if (rec) {
        effStatus = rec.status;
        effPayStatus = rec.payment_status;
      } else {
        const latest = await readOrderSnap(adminDb, order.id);
        if (!latest) throw new HttpError(500, 'Order vanished during partial refund reconciliation.');
        effStatus = latest.status;
        effPayStatus = latest.payment_status;
      }
    }
    await recordTrackingOnce(adminDb, order.id, effStatus, `Partial refund ${refundId} verified processed (${fmtInr(liveAmountPaise)}; completed: ${fmtInr(processedPaise)} / ${fmtInr(paymentAmountPaise)}). Order remains "${effPayStatus}".`, `[refund_partial:${refundId}]`);
    await recordNotificationOnce(adminDb, {
      customerId: order.customer_id, orderId: order.id, type: 'payment_update',
      title: 'Partial refund processed',
      message: `A partial refund of ${fmtInr(liveAmountPaise)} has been processed by Razorpay (Ref: ${refundId}).`,
      refId: refundId,
    });
    await finalizeWebhookEvent(adminDb, eventId, 'processed');
    return {
      received: true, orderId: order.id, refundId, partialRefund: true, outOfOrder,
      completedRefundedAmount: Number((processedPaise / 100).toFixed(2)), currency: CURRENCY, paymentStatus: effPayStatus, eventId,
    };
  }

  if (order.payment_status === 'refunded') {
    await recordTrackingOnce(adminDb, order.id, order.status, `Duplicate full refund webhook ignored (${refundId}).`, dedupMarker || `[refund_dup:${refundId}]`);
    await finalizeWebhookEvent(adminDb, eventId, 'processed');
    return { received: true, duplicate: true, orderId: order.id, refundId, eventId };
  }

  const shouldCancel = PRE_DISPATCH.has(order.status);
  let refQuery = order.payment_status === 'paid'
    ? adminDb.from('customer_orders').update({ payment_status: 'refunded', ...(shouldCancel ? { status: 'cancelled' } : {}) })
        .eq('id', order.id).eq('payment_status', 'paid').eq('razorpay_payment_id', paymentId)
    : adminDb.from('customer_orders').update({
        payment_status: 'refunded', razorpay_payment_id: paymentId, payment_verified_at: new Date().toISOString(),
        ...(shouldCancel ? { status: 'cancelled' } : {}),
      }).eq('id', order.id).eq('razorpay_order_id', livePayment.order_id).in('payment_status', ['pending', 'failed']);
  if (order.payment_status !== 'paid') {
    refQuery = order.razorpay_payment_id === paymentId
      ? refQuery.eq('razorpay_payment_id', paymentId)
      : refQuery.is('razorpay_payment_id', null);
  }
  const { data: refUpdated, error: refErr } = await refQuery.select('id, status, payment_status').maybeSingle<OrderSnap>();
  if (refErr) throw new HttpError(refErr.code === '23505' ? 409 : 500, refErr.message);
  if (!refUpdated) {
    const latest = await readOrderSnap(adminDb, order.id);
    if (!latest) throw new HttpError(500, 'Order vanished while finalizing full refund.');
    if (latest.payment_status === 'refunded') {
      await finalizeWebhookEvent(adminDb, eventId, 'processed', 'Order already marked refunded.');
      return { received: true, duplicate: true, orderId: latest.id, status: latest.status, refundId, partialRefund: false, paymentStatus: 'refunded', currency: CURRENCY, eventId };
    }
    throw new HttpError(409, `Full refund ${refundId} could not update order (${latest.status}/${latest.payment_status}).`);
  }

  await recordTrackingOnce(adminDb, refUpdated.id, refUpdated.status, `Full refund ${refundId} verified processed (${fmtInr(processedPaise)})${outOfOrder ? ' [out-of-order]' : ''}. Inventory not restocked automatically.`, `[refund_full:${refundId}]`);
  await recordNotificationOnce(adminDb, {
    customerId: order.customer_id, orderId: refUpdated.id, type: 'payment_update',
    title: 'Refund processed',
    message: `A full refund of ${fmtInr(processedPaise)} has been processed by Razorpay (Ref: ${refundId}).`,
    refId: refundId,
  });
  await finalizeWebhookEvent(adminDb, eventId, 'processed');
  return {
    received: true, orderId: refUpdated.id, status: refUpdated.status, refundId, partialRefund: false, outOfOrder,
    completedRefundedAmount: Number((processedPaise / 100).toFixed(2)), currency: CURRENCY, paymentStatus: 'refunded',
    inventoryRestored: false, restockRequired: true, eventId,
  };
}

async function handleWebhook(req: Request, rawBody: string, adminDb: SupabaseClient) {
  const webhookSecret = envRequired('RAZORPAY_WEBHOOK_SECRET');
  assertTestModeKeyId(envRequired('RAZORPAY_KEY_ID'));

  const signature = req.headers.get('x-razorpay-signature')?.trim() ?? '';
  if (!signature || !HEX_SHA256_RE.test(signature)) throw new HttpError(400, 'Missing or malformed x-razorpay-signature header.');
  if (!safeTimingEqual(await hmacSha256Hex(webhookSecret, rawBody), signature.toLowerCase())) {
    throw new HttpError(401, 'Invalid Razorpay webhook signature.');
  }

  let event: Record<string, unknown>;
  try {
    event = JSON.parse(rawBody) as Record<string, unknown>;
  } catch {
    throw new HttpError(400, 'Invalid JSON webhook payload.');
  }

  const payloadHash = await sha256Hex(rawBody);
  const eventId = req.headers.get('x-razorpay-event-id')?.trim() || `sha256:${payloadHash}`;
  const eventType = String(event.event ?? 'unknown').trim() || 'unknown';
  const claimState = await claimWebhookEvent(adminDb, { eventId, eventType, payloadHash });
  if (claimState !== 'claimed') {
    return { received: true, duplicate: true, ...(claimState === 'in_progress' ? { inProgress: true } : {}), eventId };
  }

  const payload = (event.payload ?? {}) as {
    order?: { entity?: RzpOrder }; payment?: { entity?: RzpPayment }; refund?: { entity?: RzpRefund };
  };
  const dedupMarker = `[rzp_evt:${eventId}]`;

  try {
    if (eventType === 'payment.captured' || eventType === 'order.paid') {
      const rpOrderId = String(payload.payment?.entity?.order_id ?? payload.order?.entity?.id ?? '').trim();
      const paymentId = String(payload.payment?.entity?.id ?? '').trim();
      if (!rpOrderId || !paymentId) {
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', 'Missing order_id or payment_id.');
        return { received: true, ignored: true, eventId };
      }
      assertRzpId(rpOrderId, 'razorpay_order_id');
      assertRzpId(paymentId, 'razorpay_payment_id');

      const order = await findOrder(adminDb, 'razorpay_order_id', rpOrderId);
      if (!order) {
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', `No matching order for ${rpOrderId}.`);
        return { received: true, unmatched: true, eventId };
      }
      if (isClosedOrder(order)) {
        await recordTrackingOnce(adminDb, order.id, order.status, `Webhook ${eventType} blocked on ${order.status}/${order.payment_status} order (${paymentId}).`, `[blocked:${paymentId}]`);
        await recordNotificationOnce(adminDb, {
          customerId: order.customer_id, orderId: order.id, type: 'payment_update',
          title: 'Payment blocked on cancelled order',
          message: `Payment arrived for a cancelled order and was not confirmed (Ref: ${paymentId}).`,
          refId: paymentId,
        });
        await finalizeWebhookEvent(adminDb, eventId, 'processed', `Blocked payment for ${order.status} order.`);
        return { received: true, blockedCancelledOrder: true, orderId: order.id, eventId };
      }
      const result = await confirmCapturedPayment({ adminDb, order, rpOrderId, paymentId, source: 'webhook', dedupMarker });
      await finalizeWebhookEvent(adminDb, eventId, 'processed');
      return { received: true, duplicate: result.alreadyVerified, orderId: result.updatedOrder.id, eventId };
    }

    if (eventType === 'payment.failed') {
      const rpOrderId = String(payload.payment?.entity?.order_id ?? payload.order?.entity?.id ?? '').trim();
      const rawPayId = String(payload.payment?.entity?.id ?? '').trim();
      if (!rpOrderId) {
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', 'Missing order_id in payment.failed.');
        return { received: true, ignored: true, eventId };
      }
      assertRzpId(rpOrderId, 'razorpay_order_id');
      const requestedPaymentId = rawPayId ? assertRzpId(rawPayId, 'razorpay_payment_id') : '';

      const order = await findOrder(adminDb, 'razorpay_order_id', rpOrderId);
      if (!order) {
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', `No matching order for ${rpOrderId}.`);
        return { received: true, unmatched: true, eventId };
      }
      if (order.payment_status === 'paid' || isClosedOrder(order)) {
        await recordTrackingOnce(adminDb, order.id, order.status, `Ignored payment.failed webhook because order is ${order.status}/${order.payment_status}.`, `[pay_fail_ignored_closed:${requestedPaymentId || rpOrderId}]`);
        await finalizeWebhookEvent(adminDb, eventId, 'ignored');
        return { received: true, ignored: true, orderId: order.id, eventId };
      }

      const inspection = await inspectOrderPaymentFailure({ order, rpOrderId, requestedPaymentId });
      if (inspection.outcome !== 'confirmed_failed') {
        const note = inspection.outcome === 'blocked_active'
          ? `Ignored payment.failed: active payment ${inspection.payment.id} (${inspection.payment.status}) exists.`
          : inspection.outcome === 'in_flight'
            ? `Ignored payment.failed: in-progress payment ${inspection.payment.id} exists.`
            : `Ignored payment.failed: ${inspection.reason}`;
        await recordTrackingOnce(adminDb, order.id, order.status, note, `[pay_fail_ignored:${eventId}]`);
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', note);
        return { received: true, ignored: true, orderId: order.id, eventId };
      }

      const { data: updated, error: updErr } = await adminDb
        .from('customer_orders')
        .update({ payment_status: 'failed' })
        .eq('id', order.id)
        .eq('razorpay_order_id', rpOrderId)
        .eq('payment_status', 'pending')
        .neq('status', 'cancelled')
        .select('id, status, payment_status')
        .maybeSingle<OrderSnap>();
      if (updErr) throw new HttpError(500, updErr.message);

      if (!updated) {
        const latest = await readOrderSnap(adminDb, order.id);
        if (!latest) throw new HttpError(500, 'Order vanished during payment.failed webhook.');
        if (latest.payment_status === 'failed' && latest.status !== 'cancelled') {
          await recordTrackingOnce(adminDb, latest.id, latest.status, 'Repeated payment.failed webhook recorded.', `[failed:${inspection.payment.id}]`);
          await finalizeWebhookEvent(adminDb, eventId, 'processed', 'Order was already marked failed.');
          return { received: true, duplicate: true, orderId: latest.id, eventId };
        }
        await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Order transitioned to ${latest.status}/${latest.payment_status}.`);
        return { received: true, ignored: true, orderId: latest.id, eventId };
      }

      const detail = String(inspection.payment.error_description || 'Payment failed at Razorpay.').trim().slice(0, 280);
      await recordTrackingOnce(adminDb, updated.id, updated.status, detail, `[failed:${inspection.payment.id}]`);
      await recordNotificationOnce(adminDb, {
        customerId: order.customer_id, orderId: updated.id, type: 'payment_update',
        title: 'Payment unsuccessful',
        message: `${detail} Please retry from your order page (Ref: ${inspection.payment.id}).`,
        refId: inspection.payment.id,
      });
      await finalizeWebhookEvent(adminDb, eventId, 'processed');
      return { received: true, orderId: updated.id, eventId };
    }

    if (eventType === 'refund.created' || eventType === 'refund.failed' || eventType === 'refund.processed') {
      return await handleRefundWebhook({ adminDb, eventId, eventType, refundEntity: payload.refund?.entity, dedupMarker });
    }

    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Unhandled event type: ${eventType}`);
    return { received: true, ignored: true, event: eventType, eventId };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected webhook processing error.';
    try {
      await finalizeWebhookEvent(adminDb, eventId, 'failed', msg);
    } catch (finErr) {
      console.error('[razorpay-payment] Failed to mark webhook failed:', finErr instanceof Error ? finErr.message : 'unknown');
    }
    throw err;
  }
}

async function handleRefund(req: Request, body: Record<string, unknown>, adminDb: SupabaseClient): Promise<never> {
  await authenticateAdmin(req, adminDb);
  getRazorpayKeyPair();
  const orderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';
  if (orderId && !UUID_RE.test(orderId)) throw new HttpError(400, 'Invalid orderId format.');
  throw new HttpError(
    501,
    'Refund initiation is safely disabled because the database lacks an atomic refund-lock or refund-ledger mechanism to prevent concurrent duplicate refunds.',
    {
      refundInitiated: false,
      requiredDatabaseProtection:
        'Add a refund ledger table with a unique (order_id, idempotency_key) constraint and/or a SECURITY DEFINER RPC using SELECT ... FOR UPDATE (or pg_advisory_xact_lock). Confirmed refunds are reconciled via refund.processed webhooks.',
    },
  );
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const queryAction = url.searchParams.get('action')?.trim() ?? '';
  const isWebhook = url.pathname.replace(/\/+$/, '').endsWith('/webhook') || queryAction === 'webhook';
  const corsHeaders = isWebhook ? undefined : getCorsHeaders(req);

  if (req.method === 'OPTIONS') {
    return isWebhook ? new Response('Method not allowed', { status: 405 }) : new Response('ok', { status: 200, headers: corsHeaders });
  }

  try {
    if (isWebhook) {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed for webhook.');
      return jsonResponse(await handleWebhook(req, await req.text(), getAdminClient()));
    }
    if (req.method === 'GET') {
      if (queryAction === 'config' || !queryAction) return jsonResponse(handleConfig(), 200, corsHeaders);
      throw new HttpError(405, 'Use POST for transactional Razorpay actions.');
    }
    if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');

    let body: Record<string, unknown> = {};
    const rawText = await req.text();
    if (rawText.trim()) {
      try {
        const parsed: unknown = JSON.parse(rawText);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new HttpError(400, 'Request body must be a JSON object.');
        body = parsed as Record<string, unknown>;
      } catch (parseErr) {
        if (parseErr instanceof HttpError) throw parseErr;
        throw new HttpError(400, 'Request body must be valid JSON.');
      }
    }

    const action = queryAction || (typeof body.action === 'string' ? body.action.trim() : '');
    if (!action) throw new HttpError(400, 'Payment action is required.');
    if (action === 'config') return jsonResponse(handleConfig(), 200, corsHeaders);

    const adminDb = getAdminClient();
    if (action === 'create-order') return jsonResponse(await handleCreateOrder(req, body, adminDb), 200, corsHeaders);
    if (action === 'verify-payment') return jsonResponse(await handleVerifyPayment(req, body, adminDb), 200, corsHeaders);
    if (action === 'mark-failed') return jsonResponse(await handleMarkFailed(req, body, adminDb), 200, corsHeaders);
    if (action === 'refund') return jsonResponse(await handleRefund(req, body, adminDb), 200, corsHeaders);
    throw new HttpError(400, `Unknown payment action: ${action}`);
  } catch (err) {
    if (err instanceof HttpError) return jsonResponse({ error: err.message, ...(err.details ?? {}) }, err.status, corsHeaders);
    console.error('[razorpay-payment unhandled error]', err instanceof Error ? err.message : 'unknown');
    return jsonResponse({ error: 'Unexpected Razorpay Edge Function error.' }, 500, corsHeaders);
  }
});
