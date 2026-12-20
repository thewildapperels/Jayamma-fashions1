// Jayamma Fashions — Single-Store Razorpay Payment Edge Function (Supabase Deno Runtime)
// Adapted exclusively to the verified public schema:
//   customer_orders, customer_order_items, customer_order_tracking_events,
//   customer_notifications, product_variants, addresses,
//   user_roles, razorpay_webhook_events
//
// Existing checkout RPC reused:
//   create_secure_customer_order(p_address_id uuid, p_items jsonb) -> uuid
//
// Permitted customer_orders.payment_status: pending | paid | failed | refunded
// Permitted customer_orders.status: placed | confirmed | processing | shipped | delivered | cancelled
//
// IMPORTANT:
// - Never deploy or expose server secrets to frontend code.
// - This function intentionally does NOT perform stale-read absolute stock updates
//   on refunds; atomic refund/restock and multi-table confirmation require dedicated
//   database RPCs (documented in the implementation report).

import { createClient, type SupabaseClient, type User } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RZP_ID_RE = /^[a-zA-Z0-9_]{6,64}$/;
const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9._:-]{8,100}$/;

const PERMITTED_PRE_DISPATCH_STATUSES = new Set(['placed', 'confirmed', 'processing']);
const STALE_WEBHOOK_PROCESSING_MS = 5 * 60 * 1000;

class HttpError extends Error {
status: number;
details?: Record<string, unknown>;

constructor(status: number, message: string, details?: Record<string, unknown>) {
super(message);
this.status = status;
this.details = details;
}
}

function getAllowedOrigins(): string[] {
const raw: string = Deno.env.get('ALLOWED_ORIGINS')?.trim() ?? '';

if (!raw) return [];

return raw
.split(',')
.map((entry: string) => entry.trim().replace(/\/+$/, ''))
.filter(Boolean);
}

function getCorsHeaders(req: Request): Record<string, string> {
const headers: Record<string, string> = {
'Access-Control-Allow-Headers':
'authorization, x-client-info, apikey, content-type, x-razorpay-signature, x-razorpay-event-id',
'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
Vary: 'Origin',
};

const requestOrigin = (req.headers.get('Origin') ?? '').trim().replace(/\/+$/, '');
const allowedOrigins = getAllowedOrigins();

if (requestOrigin && allowedOrigins.includes(requestOrigin)) {
headers['Access-Control-Allow-Origin'] = requestOrigin;
}

return headers;
}

function jsonResponse(
body: unknown,
status = 200,
corsHeaders?: Record<string, string>,
): Response {
return new Response(JSON.stringify(body), {
status,
headers: {
...(corsHeaders ?? {}),
'Content-Type': 'application/json',
'Cache-Control': 'no-store',
},
});
}

function envRequired(name: string): string {
const value = Deno.env.get(name)?.trim() ?? '';
if (!value) {
throw new HttpError(503, `Missing required server configuration: ${name}`);
}
return value;
}

function getSupabasePublicKey(): string {
const key =
Deno.env.get('SUPABASE_ANON_KEY')?.trim() ||
Deno.env.get('SUPABASE_PUBLISHABLE_KEY')?.trim() ||
'';
if (!key) {
throw new HttpError(
503,
'Missing SUPABASE_ANON_KEY or SUPABASE_PUBLISHABLE_KEY configuration for user-scoped RPC calls.',
);
}
return key;
}

function getAdminClient(): SupabaseClient {
return createClient(envRequired('SUPABASE_URL'), envRequired('SUPABASE_SERVICE_ROLE_KEY'), {
auth: { autoRefreshToken: false, persistSession: false },
});
}

function getUserClient(bearerToken: string): SupabaseClient {
  return createClient(envRequired('SUPABASE_URL'), getSupabasePublicKey(), {
    auth: { autoRefreshToken: false, persistSession: false },
    global: {
      headers: {
        Authorization: `Bearer ${bearerToken}`,
      },
    },
  });
}

const textEncoder = new TextEncoder();

function toHex(buffer: ArrayBuffer): string {
return Array.from(new Uint8Array(buffer))
.map((b) => b.toString(16).padStart(2, '0'))
.join('');
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
const key = await crypto.subtle.importKey(
'raw',
textEncoder.encode(secret),
{ name: 'HMAC', hash: 'SHA-256' },
false,
['sign'],
);
return toHex(await crypto.subtle.sign('HMAC', key, textEncoder.encode(message)));
}

async function sha256Hex(message: string): Promise<string> {
return toHex(await crypto.subtle.digest('SHA-256', textEncoder.encode(message)));
}

function safeTimingEqual(a: string, b: string): boolean {
if (!a || !b || a.length !== b.length) return false;
let diff = 0;
for (let i = 0; i < a.length; i++) {
diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
}
return diff === 0;
}

function getRazorpayKeyPair(): {
keyId: string;
keySecret: string;
mode: 'test' | 'live' | 'unknown';
} {
const keyId = envRequired('RAZORPAY_KEY_ID');
const keySecret = envRequired('RAZORPAY_KEY_SECRET');
const mode = keyId.startsWith('rzp_test_')
? 'test'
: keyId.startsWith('rzp_live_')
? 'live'
: 'unknown';
return { keyId, keySecret, mode };
}

function toPaise(amountMajor: number): number {
return Math.round(Number(amountMajor) * 100);
}

function assertRazorpayId(value: string, label: string): string {
const trimmed = value.trim();
if (!RZP_ID_RE.test(trimmed)) {
throw new HttpError(400, Invalid ${label} format.);
}
return trimmed;
}

async function razorpayRequest<T = Record<string, unknown>>(
path: string,
method: 'GET' | 'POST' = 'GET',
body?: unknown,
): Promise<T> {
const { keyId, keySecret } = getRazorpayKeyPair();
const res = await fetch(https://api.razorpay.com/v1/${path}, {
method,
headers: {
Authorization: Basic ${btoa(${keyId}:${keySecret})},
'Content-Type': 'application/json',
},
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
const errObj = parsed.error as { description?: string } | undefined;
throw new HttpError(
res.status >= 400 && res.status < 500 ? 400 : 502,
errObj?.description || Razorpay gateway request failed (${res.status}).,
);
}

return parsed as T;
}

async function authenticateCustomer(
req: Request,
adminDb: SupabaseClient,
): Promise<{
user: User;
token: string;
}> {
const authHeader = req.headers.get('Authorization') || '';
if (!/^Bearer\s+/i.test(authHeader)) {
throw new HttpError(401, 'Customer authentication is required.');
}
const token = authHeader.replace(/^Bearer\s+/i, '').trim();
if (!token) {
throw new HttpError(401, 'Customer access token is missing.');
}

const { data, error } = await adminDb.auth.getUser(token);
if (error || !data.user) {
throw new HttpError(401, 'Invalid or expired customer session. Please sign in again.');
}

return { user: data.user, token };
}

async function authenticateOwner(
req: Request,
adminDb: SupabaseClient,
): Promise<{ user: User; token: string }> {
const auth = await authenticateCustomer(req, adminDb);
const { data: roleRows, error: roleErr } = await adminDb
.from('user_roles')
.select('role')
.eq('user_id', auth.user.id)
.eq('role', 'admin')
.returns<Array<{ role: 'admin' }>>();

if (roleErr) {
throw new HttpError(500, 'Unable to verify admin permissions.');
}
if (!roleRows || roleRows.length === 0) {
throw new HttpError(403, 'Admin authorization is required for this action.');
}

return auth;
}

function extractCreatedOrderUuid(rpcResult: unknown): string {
if (typeof rpcResult === 'string' && UUID_RE.test(rpcResult.trim())) {
return rpcResult.trim();
}
throw new HttpError(500, 'create_secure_customer_order did not return a valid UUID.');
}

async function hasTrackingNoteMarker(
adminDb: SupabaseClient,
orderId: string,
marker: string,
): Promise<boolean> {
const { data, error } = await adminDb
.from('customer_order_tracking_events')
.select('id')
.eq('order_id', orderId)
.ilike('note', %${marker}%)
.limit(1)
.returns<Array<{ id: string }>>();

if (error) {
console.warn('[razorpay-payment] Tracking marker lookup warning:', error.message);
return false;
}
return Boolean(data && data.length > 0);
}

async function recordTrackingEventOnce(
adminDb: SupabaseClient,
orderId: string,
status: CustomerOrderStatus,
note: string,
dedupMarker?: string,
): Promise<void> {
if (dedupMarker && (await hasTrackingNoteMarker(adminDb, orderId, dedupMarker))) {
return;
}
const { error } = await adminDb.from('customer_order_tracking_events').insert({
order_id: orderId,
status,
note: dedupMarker ? ${note} ${dedupMarker} : note,
});
if (error) {
console.warn('[razorpay-payment] Failed to write tracking event:', error.message);
}
}

type NotificationType =
| 'order_update'
| 'payment_update'
| 'shipment_update'
| 'promotion'
| 'general';

async function recordCustomerNotification(
adminDb: SupabaseClient,
params: {
customerId: string;
orderId: string;
type: NotificationType;
title: string;
message: string;
},
): Promise<void> {
const { error } = await adminDb.from('customer_notifications').insert({
customer_id: params.customerId,
order_id: params.orderId,
notification_type: params.type,
title: params.title,
message: params.message,
});
if (error) {
console.warn('[razorpay-payment] Failed to write customer notification:', error.message);
}
}

type CustomerOrderStatus =
| 'placed'
| 'confirmed'
| 'processing'
| 'shipped'
| 'delivered'
| 'cancelled';

type PaymentStatus = 'pending' | 'paid' | 'failed' | 'refunded';

type CustomerOrderRow = {
id: string;
customer_id: string;
status: CustomerOrderStatus;
subtotal: number;
shipping_fee: number;
total: number;
currency: string;
payment_status: PaymentStatus;
razorpay_order_id: string | null;
razorpay_payment_id: string | null;
payment_verified_at: string | null;
};

type VariantRow = {
id: string;
product_id: string;
size: string;
colour: string;
};

type WebhookEventRow = {
event_id: string;
event_type: string;
payload_hash: string;
processing_status: string;
received_at: string;
processed_at: string | null;
error_message: string | null;
};

type RazorpayOrderEntity = {
id: string;
amount: number;
currency: string;
status: string;
};

type RazorpayPaymentEntity = {
id: string;
order_id: string;
amount: number;
amount_refunded?: number;
refund_status?: 'null' | 'partial' | 'full' | null;
currency: string;
status: string;
method?: string;
error_description?: string;
};

type RazorpayRefundEntity = {
id: string;
payment_id: string;
amount: number;
currency?: string;
status?: string;
notes?: Record<string, string>;
};

type RazorpayRefundListResponse = {
items?: RazorpayRefundEntity[];
};

const ORDER_SELECT_COLS =
'id, customer_id, status, subtotal, shipping_fee, total, currency, payment_status, razorpay_order_id, razorpay_payment_id, payment_verified_at';

function handleConfig() {
const keyId = Deno.env.get('RAZORPAY_KEY_ID')?.trim() ?? '';
const keySecret = Deno.env.get('RAZORPAY_KEY_SECRET')?.trim() ?? '';
const configured = Boolean(keyId && keySecret);
const mode = !configured
? 'unconfigured'
: keyId.startsWith('rzp_test_')
? 'test'
: keyId.startsWith('rzp_live_')
? 'live'
: 'unknown';

return {
configured,
mode,
keyId: configured ? keyId : null,
currency: 'INR',
merchantName: 'Jayamma Fashions',
};
}

async function handleCreateOrder(
req: Request,
body: Record<string, unknown>,
adminDb: SupabaseClient,
) {
const { user, token } = await authenticateCustomer(req, adminDb);
const { keyId, mode } = getRazorpayKeyPair();

const existingOrderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';

// Branch A: Safe retry for an existing unpaid, non-cancelled customer_orders row
if (existingOrderId) {
if (!UUID_RE.test(existingOrderId)) {
throw new HttpError(400, 'Invalid orderId format.');
}

const { data: order, error: ordErr } = await adminDb  
  .from('customer_orders')  
  .select(ORDER_SELECT_COLS)  
  .eq('id', existingOrderId)  
  .maybeSingle<CustomerOrderRow>();  

if (ordErr) throw new HttpError(500, ordErr.message);  
if (!order) throw new HttpError(404, 'Order not found.');  
if (order.customer_id !== user.id) {  
  throw new HttpError(403, 'You are not authorized to pay for this order.');  
}  
if (order.status === 'cancelled' || order.payment_status === 'refunded') {  
  throw new HttpError(409, 'Cancelled or refunded orders cannot accept payment.');  
}  
if (order.payment_status === 'paid') {  
  throw new HttpError(409, 'This order has already been paid.');  
}  

const amountPaise = toPaise(order.total);  
if (!Number.isFinite(amountPaise) || amountPaise <= 0) {  
  throw new HttpError(400, 'Order total is invalid for payment.');  
}  
const currency = (order.currency || 'INR').toUpperCase();  

if (order.razorpay_order_id) {  
  const existingRpOrder = await razorpayRequest<RazorpayOrderEntity>(  
    `orders/${encodeURIComponent(order.razorpay_order_id)}`,  
  );  
  if (existingRpOrder.status === 'paid') {  
    throw new HttpError(409, 'Payment for this Razorpay order is already captured; please verify.');  
  }  
  if (  
    Number(existingRpOrder.amount) === amountPaise &&  
    String(existingRpOrder.currency || '').toUpperCase() === currency  
  ) {  
    return {  
      orderId: order.id,  
      razorpayOrderId: existingRpOrder.id,  
      amount: existingRpOrder.amount,  
      amountPaise: existingRpOrder.amount,  
      currency: existingRpOrder.currency,  
      subtotal: order.subtotal,  
      shippingFee: order.shipping_fee,  
      total: order.total,  
      keyId,  
      mode,  
      reused: true,  
    };  
  }  
  // Never replace a persisted Razorpay order reference. Reconcile it manually instead.  
  throw new HttpError(409, 'The existing Razorpay order reference does not match this order total or currency. Payment retry is paused for safe reconciliation.');  
}  

const rpOrder = await razorpayRequest<RazorpayOrderEntity>('orders', 'POST', {  
  amount: amountPaise,  
  currency,  
  receipt: `jf_${order.id.replace(/-/g, '').slice(0, 20)}`,  
  notes: {  
    brand: 'Jayamma Fashions',  
    customer_order_id: order.id,  
    customer_id: user.id,  
  },  
});  

const { data: attached, error: updErr } = await adminDb  
  .from('customer_orders')  
  .update({ razorpay_order_id: rpOrder.id })  
  .eq('id', order.id)  
  .eq('customer_id', user.id)  
  .neq('status', 'cancelled')  
  .in('payment_status', ['pending', 'failed'])  
  .select('id')  
  .maybeSingle<{ id: string }>();  

if (updErr) {  
  if (updErr.code === '23505') {  
    throw new HttpError(409, 'Razorpay order ID is already assigned to another order.');  
  }  
  throw new HttpError(500, updErr.message);  
}  
if (!attached) {  
  throw new HttpError(409, 'Order state changed before Razorpay order could be attached.');  
}  

return {  
  orderId: order.id,  
  razorpayOrderId: rpOrder.id,  
  amount: rpOrder.amount,  
  amountPaise: rpOrder.amount,  
  currency: rpOrder.currency,  
  subtotal: order.subtotal,  
  shippingFee: order.shipping_fee,  
  total: order.total,  
  keyId,  
  mode,  
};

}

// Branch B: New checkout order created strictly via create_secure_customer_order(p_address_id, p_items)
const addressId = typeof body.addressId === 'string' ? body.addressId.trim() : '';
const rawItems = Array.isArray(body.items) ? body.items : [];

if (!UUID_RE.test(addressId)) {
throw new HttpError(400, 'A valid delivery addressId (UUID) is required.');
}
if (rawItems.length < 1 || rawItems.length > 50) {
throw new HttpError(400, 'Your shopping bag must contain between 1 and 50 items.');
}

// Verify the selected delivery address belongs to the authenticated customer
const { data: addrRow, error: addrErr } = await adminDb
.from('addresses')
.select('id, customer_id')
.eq('id', addressId)
.eq('customer_id', user.id)
.maybeSingle<{ id: string; customer_id: string }>();

if (addrErr) throw new HttpError(500, addrErr.message);
if (!addrRow) {
throw new HttpError(404, 'Delivery address not found for your account.');
}

// Aggregate & validate variant UUIDs and quantities
const aggregated = new Map<string, number>();
for (const item of rawItems) {
if (!item || typeof item !== 'object') {
throw new HttpError(400, 'Invalid bag item payload.');
}
const rec = item as Record<string, unknown>;
const variantId = String(rec.variant_id ?? rec.variantId ?? '').trim();
const quantity = Number(rec.quantity ?? rec.qty);
if (!UUID_RE.test(variantId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
throw new HttpError(
400,
'Each bag item requires a valid variant UUID and an integer quantity between 1 and 99.',
);
}
aggregated.set(variantId, (aggregated.get(variantId) || 0) + quantity);
}

const variantIds = Array.from(aggregated.keys());
const { data: variantRows, error: varErr } = await adminDb
.from('product_variants')
.select('id, product_id, size, colour')
.in('id', variantIds)
.returns<VariantRow[]>();

if (varErr) throw new HttpError(500, varErr.message);
if (!variantRows || variantRows.length !== variantIds.length) {
throw new HttpError(400, 'One or more selected garment variants could not be found.');
}

const variantMap = new Map<string, VariantRow>(
variantRows.map((v: VariantRow) => [String(v.id), v]),
);
const rpcItems = variantIds.map((vid) => {
const v = variantMap.get(vid)!;
return {
variant_id: vid,
product_id: v.product_id,
size: v.size,
colour: v.colour,
quantity: aggregated.get(vid)!,
};
});

// Call existing SECURITY DEFINER checkout RPC with the caller's JWT so auth.uid() applies
const userClient = getUserClient(token);
const { data: rpcOrderResult, error: rpcErr } = await userClient.rpc(
'create_secure_customer_order',
{
p_address_id: addressId,
p_items: rpcItems,
},
);

if (rpcErr) {
throw new HttpError(400, rpcErr.message || 'Could not create secure customer order.');
}

const createdOrderId = extractCreatedOrderUuid(rpcOrderResult);

// Read authoritative totals back from customer_orders (never trust client-supplied amounts)
const { data: createdOrder, error: fetchErr } = await adminDb
.from('customer_orders')
.select(ORDER_SELECT_COLS)
.eq('id', createdOrderId)
.maybeSingle<CustomerOrderRow>();

if (fetchErr || !createdOrder) {
throw new HttpError(500, fetchErr?.message || 'Created customer order could not be retrieved.');
}
if (createdOrder.customer_id !== user.id) {
throw new HttpError(403, 'Order ownership verification failed.');
}
if (createdOrder.status === 'cancelled' || createdOrder.payment_status === 'refunded') {
throw new HttpError(409, 'Order was cancelled before payment could be initialized.');
}

const amountPaise = toPaise(createdOrder.total);
if (!Number.isFinite(amountPaise) || amountPaise <= 0) {
throw new HttpError(400, 'Computed order total must be greater than zero.', {
orderId: createdOrder.id,
});
}

const currency = (createdOrder.currency || 'INR').toUpperCase();

let rpOrder: RazorpayOrderEntity;
try {
rpOrder = await razorpayRequest<RazorpayOrderEntity>('orders', 'POST', {
amount: amountPaise,
currency,
receipt: jf_${createdOrder.id.replace(/-/g, '').slice(0, 20)},
notes: {
brand: 'Jayamma Fashions',
customer_order_id: createdOrder.id,
customer_id: user.id,
},
});
} catch (err) {
// Keep the DB order intact in placed/pending state so the customer can safely retry via orderId
// without touching inventory directly.
await recordTrackingEventOnce(
adminDb,
createdOrder.id,
createdOrder.status,
'Razorpay order initialization failed. Customer may safely retry payment using this order.',
);
const msg = err instanceof Error ? err.message : 'Razorpay order creation failed.';
throw new HttpError(502, msg, { orderId: createdOrder.id, retryable: true });
}

const { data: updatedOrder, error: attachErr } = await adminDb
.from('customer_orders')
.update({ razorpay_order_id: rpOrder.id })
.eq('id', createdOrder.id)
.eq('customer_id', user.id)
.is('razorpay_order_id', null)
.neq('status', 'cancelled')
.in('payment_status', ['pending', 'failed'])
.select('id')
.maybeSingle<{ id: string }>();

if (attachErr) {
if (attachErr.code === '23505') {
throw new HttpError(409, 'Razorpay order ID conflicted with an existing order.', {
orderId: createdOrder.id,
retryable: true,
});
}
throw new HttpError(500, attachErr.message, { orderId: createdOrder.id, retryable: true });
}
if (!updatedOrder) {
throw new HttpError(
409,
'Order state changed before Razorpay order reference could be persisted.',
{ orderId: createdOrder.id, retryable: true },
);
}

return {
orderId: createdOrder.id,
razorpayOrderId: rpOrder.id,
amount: rpOrder.amount,
amountPaise: rpOrder.amount,
currency: rpOrder.currency,
subtotal: createdOrder.subtotal,
shippingFee: createdOrder.shipping_fee,
total: createdOrder.total,
keyId,
mode,
};
}

async function confirmCapturedPaymentOnOrder(params: {
adminDb: SupabaseClient;
order: CustomerOrderRow;
rpOrderId: string;
paymentId: string;
sourceLabel: 'verify-payment' | 'webhook';
dedupMarker: string;
}): Promise<{ alreadyVerified: boolean; updatedOrder: CustomerOrderRow }> {
const { adminDb, order, rpOrderId, paymentId, sourceLabel, dedupMarker } = params;

// Reject payment confirmation for cancelled or refunded orders
if (order.status === 'cancelled' || order.payment_status === 'refunded') {
await recordTrackingEventOnce(
adminDb,
order.id,
order.status,
Blocked ${sourceLabel} confirmation for ${order.status}/${order.payment_status} order (Razorpay payment ${paymentId}). Manual refund review required.,
[blocked:${paymentId}],
);
await recordCustomerNotification(adminDb, {
customerId: order.customer_id,
orderId: order.id,
type: 'payment_update',
title: 'Payment received on cancelled order',
message: Order ${order.id.slice(0, 8)} is already ${order.status}. Payment ${paymentId} was not confirmed and requires refund review.,
});
throw new HttpError(409, 'This order is already cancelled or refunded and cannot be confirmed.');
}

// Verify live payment state, Razorpay order ID, amount, and currency directly from Razorpay API
let payment = await razorpayRequest<RazorpayPaymentEntity>(
payments/${encodeURIComponent(paymentId)},
);
const expectedPaise = toPaise(order.total);
const expectedCurrency = (order.currency || 'INR').toUpperCase();

if (
payment.order_id !== rpOrderId ||
Number(payment.amount) !== expectedPaise ||
String(payment.currency || '').toUpperCase() !== expectedCurrency
) {
throw new HttpError(
400,
'Razorpay payment order ID, amount, or currency does not match the database order total.',
);
}

// Capture authorized payment during interactive verification only
if (payment.status === 'authorized' && sourceLabel === 'verify-payment') {
await razorpayRequest(payments/${encodeURIComponent(paymentId)}/capture, 'POST', {
amount: expectedPaise,
currency: expectedCurrency,
});
payment = await razorpayRequest<RazorpayPaymentEntity>(
payments/${encodeURIComponent(paymentId)},
);
}

if (payment.status !== 'captured') {
throw new HttpError(409, Payment status is "${payment.status}" and is not captured yet.);
}

// Idempotent return if this exact payment was already confirmed
if (order.payment_status === 'paid') {
if (order.razorpay_payment_id && order.razorpay_payment_id !== paymentId) {
throw new HttpError(409, 'A different Razorpay payment is already linked to this order.');
}
await recordTrackingEventOnce(
adminDb,
order.id,
order.status,
Duplicate ${sourceLabel} confirmation ignored for payment ${paymentId}.,
dedupMarker,
);
return { alreadyVerified: true, updatedOrder: order };
}

// Atomic optimistic update guarded against concurrent cancellation or competing payments
const nextStatus: CustomerOrderStatus = order.status === 'placed' ? 'confirmed' : order.status;
const nowIso = new Date().toISOString();

const { data: updated, error: updErr } = await adminDb
.from('customer_orders')
.update({
payment_status: 'paid',
status: nextStatus,
razorpay_payment_id: paymentId,
payment_verified_at: nowIso,
})
.eq('id', order.id)
.eq('razorpay_order_id', rpOrderId)
.in('payment_status', ['pending', 'failed'])
.neq('status', 'cancelled')
.select(ORDER_SELECT_COLS)
.maybeSingle<CustomerOrderRow>();

if (updErr) {
if (updErr.code === '23505') {
throw new HttpError(409, 'This Razorpay payment ID is already linked to another order.');
}
throw new HttpError(500, updErr.message);
}

if (!updated) {
// Re-read authoritative state to resolve concurrent updates safely
const { data: latest, error: latestErr } = await adminDb
.from('customer_orders')
.select(ORDER_SELECT_COLS)
.eq('id', order.id)
.maybeSingle<CustomerOrderRow>();

if (latestErr || !latest) {  
  throw new HttpError(404, 'Order no longer exists.');  
}  
if (latest.status === 'cancelled' || latest.payment_status === 'refunded') {  
  throw new HttpError(409, 'Order was cancelled or refunded before payment confirmation completed.');  
}  
if (latest.payment_status === 'paid' && latest.razorpay_payment_id === paymentId) {  
  return { alreadyVerified: true, updatedOrder: latest };  
}  
throw new HttpError(409, 'Order payment state changed concurrently and could not be confirmed.');

}

await recordTrackingEventOnce(
adminDb,
updated.id,
updated.status,
Payment verified via ${sourceLabel} (${paymentId}${payment.method ?  · ${payment.method.toUpperCase()} : ''}).,
dedupMarker,
);
await recordCustomerNotification(adminDb, {
customerId: updated.customer_id,
orderId: updated.id,
type: 'payment_update',
title: 'Payment confirmed',
message: Your payment of ${expectedCurrency} ${Number(updated.total).toFixed(2)} for order ${updated.id.slice(0, 8)} has been confirmed.,
});

return { alreadyVerified: false, updatedOrder: updated };
}

async function handleVerifyPayment(
req: Request,
body: Record<string, unknown>,
adminDb: SupabaseClient,
) {
const { user } = await authenticateCustomer(req, adminDb);
const { keySecret } = getRazorpayKeyPair();

const orderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';
const rpOrderId = assertRazorpayId(String(body.razorpay_order_id ?? ''), 'razorpay_order_id');
const paymentId = assertRazorpayId(String(body.razorpay_payment_id ?? ''), 'razorpay_payment_id');
const signature = String(body.razorpay_signature ?? '').trim();

if (!signature) {
throw new HttpError(400, 'Missing razorpay_signature.');
}
if (orderId && !UUID_RE.test(orderId)) {
throw new HttpError(400, 'Invalid orderId format.');
}

const expectedSig = await hmacSha256Hex(keySecret, ${rpOrderId}|${paymentId});
if (!safeTimingEqual(expectedSig, signature)) {
throw new HttpError(400, 'Razorpay payment signature verification failed.');
}

const { data: order, error: ordErr } = await adminDb
.from('customer_orders')
.select(ORDER_SELECT_COLS)
.eq('razorpay_order_id', rpOrderId)
.maybeSingle<CustomerOrderRow>();

if (ordErr) throw new HttpError(500, ordErr.message);
if (!order) throw new HttpError(404, 'No matching order found for this Razorpay order.');
if (order.customer_id !== user.id) {
throw new HttpError(403, 'You are not authorized to verify payment for this order.');
}
if (orderId && order.id !== orderId) {
throw new HttpError(400, 'Payment does not match the specified customer order.');
}

const result = await confirmCapturedPaymentOnOrder({
adminDb,
order,
rpOrderId,
paymentId,
sourceLabel: 'verify-payment',
dedupMarker: [verify:${paymentId}],
});

return {
verified: true,
alreadyVerified: result.alreadyVerified,
orderId: result.updatedOrder.id,
status: result.updatedOrder.status,
paymentStatus: result.updatedOrder.payment_status,
razorpayPaymentId: result.updatedOrder.razorpay_payment_id,
paymentVerifiedAt: result.updatedOrder.payment_verified_at,
};
}

async function handleMarkFailed(
req: Request,
body: Record<string, unknown>,
adminDb: SupabaseClient,
) {
const { user } = await authenticateCustomer(req, adminDb);

const orderId = typeof body.orderId === 'string' ? body.orderId.trim() : '';
const cancelledByUser = Boolean(body.cancelledByUser);
const cancelOrder = Boolean(body.cancelOrder);
const reason = String(body.reason ?? '').trim().slice(0, 280);

if (!UUID_RE.test(orderId)) {
throw new HttpError(400, 'A valid orderId (UUID) is required.');
}

const { data: order, error: ordErr } = await adminDb
.from('customer_orders')
.select('id, customer_id, status, payment_status')
.eq('id', orderId)
.maybeSingle<Pick<CustomerOrderRow, 'id' | 'customer_id' | 'status' | 'payment_status'>>();

if (ordErr) throw new HttpError(500, ordErr.message);
if (!order) throw new HttpError(404, 'Order not found.');
if (order.customer_id !== user.id) {
throw new HttpError(403, 'You are not authorized to update this order.');
}

if (order.payment_status === 'paid' || order.payment_status === 'refunded' || order.status === 'cancelled') {
return {
updated: false,
status: order.status,
paymentStatus: order.payment_status,
};
}

if (cancelOrder) {
throw new HttpError(
501,
'Atomic order cancellation with inventory release requires a dedicated database RPC and cannot be performed directly in this function.',
);
}

if (cancelledByUser) {
// Keep payment_status as pending when checkout popup is dismissed so the customer can retry safely
return {
updated: false,
status: order.status,
paymentStatus: order.payment_status,
retryable: true,
};
}

const { data: failedRow, error: failErr } = await adminDb
.from('customer_orders')
.update({ payment_status: 'failed' })
.eq('id', order.id)
.eq('customer_id', user.id)
.eq('payment_status', 'pending')
.neq('status', 'cancelled')
.select('id, status, payment_status')
.maybeSingle<{ id: string; status: CustomerOrderStatus; payment_status: PaymentStatus }>();

if (failErr) throw new HttpError(500, failErr.message);

if (failedRow) {
await recordTrackingEventOnce(
adminDb,
order.id,
failedRow.status,
reason || 'Razorpay payment failed. Customer may safely retry payment.',
);
await recordCustomerNotification(adminDb, {
customerId: order.customer_id,
orderId: order.id,
type: 'payment_update',
title: 'Payment failed',
message: reason || 'Your online payment could not be completed. You can retry from your order page.',
});
}

return {
updated: Boolean(failedRow),
status: failedRow?.status ?? order.status,
paymentStatus: failedRow?.payment_status ?? order.payment_status,
retryable: true,
};
}

async function claimWebhookEvent(
adminDb: SupabaseClient,
params: { eventId: string; eventType: string; payloadHash: string },
): Promise<'claimed' | 'duplicate_processed' | 'in_progress'> {
const nowIso = new Date().toISOString();

const { error: insertErr } = await adminDb.from('razorpay_webhook_events').insert({
event_id: params.eventId,
event_type: params.eventType,
payload_hash: params.payloadHash,
processing_status: 'processing',
received_at: nowIso,
processed_at: null,
error_message: null,
});

if (!insertErr) {
return 'claimed';
}

if (insertErr.code !== '23505') {
throw new HttpError(500, Failed to record webhook event: ${insertErr.message});
}

// Event ID already exists — inspect current state
const { data: existing, error: readErr } = await adminDb
.from('razorpay_webhook_events')
.select('event_id, event_type, payload_hash, processing_status, received_at, processed_at, error_message')
.eq('event_id', params.eventId)
.maybeSingle<WebhookEventRow>();

if (readErr || !existing) {
throw new HttpError(500, readErr?.message || 'Unable to inspect existing webhook event.');
}

if (existing.payload_hash && existing.payload_hash !== params.payloadHash) {
throw new HttpError(409, 'Webhook event_id was already received with a different payload hash.');
}

if (existing.processing_status === 'processed' || existing.processing_status === 'ignored') {
return 'duplicate_processed';
}

const receivedMs = Date.parse(existing.received_at);
const isStaleProcessing =
existing.processing_status === 'processing' &&
Number.isFinite(receivedMs) &&
Date.now() - receivedMs > STALE_WEBHOOK_PROCESSING_MS;

if (existing.processing_status !== 'failed' && !isStaleProcessing) {
return 'in_progress';
}

// Atomically reclaim a failed or stale processing event
const { data: reclaimed, error: reclaimErr } = await adminDb
.from('razorpay_webhook_events')
.update({
processing_status: 'processing',
received_at: nowIso,
error_message: null,
})
.eq('event_id', params.eventId)
.eq('processing_status', existing.processing_status)
.eq('received_at', existing.received_at)
.select('event_id')
.maybeSingle<{ event_id: string }>();

if (reclaimErr) {
throw new HttpError(500, Failed to reclaim webhook event: ${reclaimErr.message});
}

return reclaimed ? 'claimed' : 'in_progress';
}

async function finalizeWebhookEvent(
adminDb: SupabaseClient,
eventId: string,
status: 'processed' | 'ignored' | 'failed',
errorMessage: string | null = null,
): Promise<void> {
const { error } = await adminDb
.from('razorpay_webhook_events')
.update({
processing_status: status,
...(status === 'failed' ? {} : { processed_at: new Date().toISOString() }),
error_message: errorMessage ? errorMessage.slice(0, 1000) : null,
})
.eq('event_id', eventId);

if (error) {
console.warn('[razorpay-payment] Failed to finalize webhook event status:', error.message);
}
}

async function handleWebhook(req: Request, rawBody: string, adminDb: SupabaseClient) {
const webhookSecret = envRequired('RAZORPAY_WEBHOOK_SECRET');

const signature = req.headers.get('x-razorpay-signature')?.trim() ?? '';
if (!signature) {
throw new HttpError(400, 'Missing x-razorpay-signature header.');
}

// Verify HMAC-SHA256 strictly against raw request body before parsing JSON
const expectedSig = await hmacSha256Hex(webhookSecret, rawBody);
if (!safeTimingEqual(expectedSig, signature)) {
throw new HttpError(401, 'Invalid Razorpay webhook signature.');
}

let event: Record<string, unknown>;
try {
event = JSON.parse(rawBody) as Record<string, unknown>;
} catch {
throw new HttpError(400, 'Invalid JSON webhook payload.');
}

const payloadHash = await sha256Hex(rawBody);
const headerEventId = req.headers.get('x-razorpay-event-id')?.trim() ?? '';
const eventId = headerEventId || sha256:${payloadHash};
const eventType = String(event.event ?? 'unknown').trim() || 'unknown';

const claimState = await claimWebhookEvent(adminDb, {
eventId,
eventType,
payloadHash,
});

if (claimState === 'duplicate_processed') {
return { received: true, duplicate: true, eventId };
}
if (claimState === 'in_progress') {
return { received: true, duplicate: true, inProgress: true, eventId };
}

const payload = (event.payload ?? {}) as {
order?: { entity?: RazorpayOrderEntity };
payment?: { entity?: RazorpayPaymentEntity };
refund?: { entity?: RazorpayRefundEntity };
};
const orderEntity = payload.order?.entity;
const paymentEntity = payload.payment?.entity;
const refundEntity = payload.refund?.entity;
const dedupMarker = [rzp_evt:${eventId}];

try {
// Event Group 1: payment.captured / order.paid
if (eventType === 'payment.captured' || eventType === 'order.paid') {
const rpOrderId = String(paymentEntity?.order_id ?? orderEntity?.id ?? '').trim();
const paymentId = String(paymentEntity?.id ?? '').trim();
if (!rpOrderId || !paymentId) {
await finalizeWebhookEvent(adminDb, eventId, 'ignored', 'Missing order_id or payment_id in payload.');
return { received: true, ignored: true, eventId };
}

assertRazorpayId(rpOrderId, 'razorpay_order_id');  
  assertRazorpayId(paymentId, 'razorpay_payment_id');  

  const { data: order, error: ordErr } = await adminDb  
    .from('customer_orders')  
    .select(ORDER_SELECT_COLS)  
    .eq('razorpay_order_id', rpOrderId)  
    .maybeSingle<CustomerOrderRow>();  

  if (ordErr) throw new HttpError(500, ordErr.message);  
  if (!order) {  
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `No matching order for ${rpOrderId}.`);  
    return { received: true, unmatched: true, eventId };  
  }  

  if (order.status === 'cancelled' || order.payment_status === 'refunded') {  
    await recordTrackingEventOnce(  
      adminDb,  
      order.id,  
      order.status,  
      `Webhook ${eventType} blocked: order is already ${order.status}/${order.payment_status} (payment ${paymentId}). Manual refund review required.`,  
      dedupMarker,  
    );  
    await recordCustomerNotification(adminDb, {  
      customerId: order.customer_id,  
      orderId: order.id,  
      type: 'payment_update',  
      title: 'Payment blocked on cancelled order',  
      message: `Payment ${paymentId} arrived for a cancelled order and was not confirmed.`,  
    });  
    await finalizeWebhookEvent(  
      adminDb,  
      eventId,  
      'processed',  
      `Blocked payment confirmation for ${order.status} order ${order.id}.`,  
    );  
    return { received: true, blockedCancelledOrder: true, orderId: order.id, eventId };  
  }  

  const result = await confirmCapturedPaymentOnOrder({  
    adminDb,  
    order,  
    rpOrderId,  
    paymentId,  
    sourceLabel: 'webhook',  
    dedupMarker,  
  });  

  await finalizeWebhookEvent(adminDb, eventId, 'processed');  
  return {  
    received: true,  
    duplicate: result.alreadyVerified,  
    orderId: result.updatedOrder.id,  
    eventId,  
  };  
}  

// Event Group 2: payment.failed  
if (eventType === 'payment.failed') {  
  const rpOrderId = String(paymentEntity?.order_id ?? orderEntity?.id ?? '').trim();  
  if (!rpOrderId) {  
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', 'Missing order_id in payment.failed payload.');  
    return { received: true, ignored: true, eventId };  
  }  
  assertRazorpayId(rpOrderId, 'razorpay_order_id');  

  const { data: order, error: ordErr } = await adminDb  
    .from('customer_orders')  
    .select('id, customer_id, status, payment_status')  
    .eq('razorpay_order_id', rpOrderId)  
    .maybeSingle<Pick<CustomerOrderRow, 'id' | 'customer_id' | 'status' | 'payment_status'>>();  

  if (ordErr) throw new HttpError(500, ordErr.message);  
  if (!order) {  
    await finalizeWebhookEvent(adminDb, eventId, 'ignored', `No matching order for ${rpOrderId}.`);  
    return { received: true, unmatched: true, eventId };  
  }  

  if (  
    order.payment_status === 'paid' ||  
    order.payment_status === 'refunded' ||  
    order.status === 'cancelled'  
  ) {  
    await recordTrackingEventOnce(  
      adminDb,  
      order.id,  
      order.status,  
      `Ignored payment.failed webhook (${paymentEntity?.id || 'unknown'}) because order is ${order.status}/${order.payment_status}.`,  
      dedupMarker,  
    );  
    await finalizeWebhookEvent(adminDb, eventId, 'ignored');  
    return { received: true, ignored: true, orderId: order.id, eventId };  
  }  

  const { error: failUpdErr } = await adminDb  
    .from('customer_orders')  
    .update({ payment_status: 'failed' })  
    .eq('id', order.id)  
    .eq('payment_status', 'pending')  
    .neq('status', 'cancelled');  

  if (failUpdErr) {  
    throw new HttpError(500, failUpdErr.message);  
  }  

  await recordTrackingEventOnce(  
    adminDb,  
    order.id,  
    order.status,  
    paymentEntity?.error_description || 'Payment authorization failed at Razorpay.',  
    dedupMarker,  
  );  
  await recordCustomerNotification(adminDb, {  
    customerId: order.customer_id,  
    orderId: order.id,  
    type: 'payment_update',  
    title: 'Payment unsuccessful',  
    message: paymentEntity?.error_description || 'Your payment failed. Please retry from your order page.',  
  });  

  await finalizeWebhookEvent(adminDb, eventId, 'processed');  
  return { received: true, orderId: order.id, eventId };  
}  

// Refund events are intentionally not applied to order state yet.  
// Full/partial refund reconciliation and inventory restock require an atomic,  
// idempotent database workflow; do not mark orders refunded from this webhook alone.  
if (eventType === 'refund.created' || eventType === 'refund.processed') {  
  await finalizeWebhookEvent(  
    adminDb,  
    eventId,  
    'ignored',  
    'Refund event received; manual reconciliation required until atomic refund/restock workflow is deployed.',  
  );  
  return { received: true, ignored: true, reason: 'refund_reconciliation_not_enabled', eventId };  
}  

await finalizeWebhookEvent(adminDb, eventId, 'ignored', `Unhandled event type: ${eventType}`);  
return { received: true, ignored: true, event: eventType, eventId };

} catch (err) {
const message = err instanceof Error ? err.message : 'Unexpected webhook processing error.';
await finalizeWebhookEvent(adminDb, eventId, 'failed', message);
throw err;
}
}

Deno.serve(async (req: Request) => {
const url = new URL(req.url);
const queryAction = url.searchParams.get('action')?.trim() ?? '';
const isWebhook = url.pathname.endsWith('/webhook') || queryAction === 'webhook';
const corsHeaders = isWebhook ? undefined : getCorsHeaders(req);

if (req.method === 'OPTIONS') {
if (isWebhook) {
return new Response('Method not allowed', { status: 405 });
}
return new Response('ok', { headers: corsHeaders });
}

try {
if (isWebhook) {
if (req.method !== 'POST') {
throw new HttpError(405, 'Method not allowed for webhook.');
}
const rawBody = await req.text();
const adminDb = getAdminClient();
return jsonResponse(await handleWebhook(req, rawBody, adminDb));
}

if (req.method === 'GET') {  
  if (queryAction === 'config' || !queryAction) {  
    return jsonResponse(handleConfig(), 200, corsHeaders);  
  }  
  throw new HttpError(405, 'Use POST for transactional Razorpay actions.');  
}  

if (req.method !== 'POST') {  
  throw new HttpError(405, 'Method not allowed.');  
}  

let body: Record<string, unknown> = {};  
const rawText = await req.text();  
if (rawText.trim()) {  
  try {  
    const parsed: unknown = JSON.parse(rawText);  
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {  
      throw new HttpError(400, 'Request body must be a JSON object.');  
    }  
    body = parsed as Record<string, unknown>;  
  } catch (parseErr) {  
    if (parseErr instanceof HttpError) throw parseErr;  
    throw new HttpError(400, 'Request body must be valid JSON.');  
  }  
}  

const action = queryAction || (typeof body.action === 'string' ? body.action.trim() : '');  
if (!action) {  
  throw new HttpError(400, 'Payment action is required.');  
}  

if (action === 'config') {  
  return jsonResponse(handleConfig(), 200, corsHeaders);  
}  

const adminDb = getAdminClient();  

if (action === 'create-order') {  
  return jsonResponse(await handleCreateOrder(req, body, adminDb), 200, corsHeaders);  
}  
if (action === 'verify-payment') {  
  return jsonResponse(await handleVerifyPayment(req, body, adminDb), 200, corsHeaders);  
}  
if (action === 'mark-failed') {  
  return jsonResponse(await handleMarkFailed(req, body, adminDb), 200, corsHeaders);  
}  
if (action === 'refund') {  
  throw new HttpError(501, 'Refund processing is not enabled yet. Use the approved manual refund workflow until atomic refund and inventory reconciliation is implemented.');  
}  

throw new HttpError(400, `Unknown payment action: ${action}`);

} catch (err) {
if (err instanceof HttpError) {
return jsonResponse(
{ error: err.message, ...(err.details ?? {}) },
err.status,
corsHeaders,
);
}
console.error('[razorpay-payment unhandled error]', err instanceof Error ? err.message : 'unknown');
return jsonResponse(
{ error: 'Unexpected Razorpay Edge Function error.' },
500,
corsHeaders,
);
}
});
