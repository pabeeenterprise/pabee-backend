import crypto from 'crypto';
import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import compression from 'compression';
import { PrismaClient, Prisma } from '@prisma/client';
import { Webhook } from 'svix';
import { ClerkExpressRequireAuth } from '@clerk/clerk-sdk-node';
import Razorpay from 'razorpay';
import { encrypt, decrypt } from './utils/encryption';
import * as webpushModule from 'web-push';
import type { PushSubscription } from 'web-push';
import { createCheckinRouter, mergeCheckinConfig, OFFER_TEMPLATES } from './routes/checkin';
import { getVendorRazorpayContext } from './utils/razorpayClient';
import { createWave2Router } from './routes/wave2';
import { createWave3Router } from './routes/wave3';
import { createCustomersRouter } from './routes/customers';
import { isValidHexColor, isValidRazorpayKeyId, isValidUpiId } from './utils/wave2Validation';
import {
  createRazorpayReconciler,
  verifyRazorpayWebhookSignature,
} from './utils/razorpayReconcile';
import {
  allocateFyBillNo,
  checkPinRateLimit,
  clearPinFailures,
  isWeakPin,
  logVendorAction,
  recordPinFailure,
} from './utils/wave1Helpers';

const webpush =
  typeof webpushModule.setVapidDetails === 'function'
    ? webpushModule
    : (webpushModule as unknown as { default?: typeof webpushModule }).default;

interface AuthedRequest extends Request {
  auth?: { userId?: string | null };
  vendorId?: string;
}

const prisma = new PrismaClient();
const app = express();
const PACKING_FEE_INR = 10;
const VAPID_PUBLIC_KEY = process.env.VAPID_PUBLIC_KEY?.trim();
const VAPID_PRIVATE_KEY = process.env.VAPID_PRIVATE_KEY?.trim();
const VAPID_SUBJECT = (process.env.VAPID_SUBJECT || 'mailto:support@orderustaad.com').trim();

let isWebPushConfigured = false;
if (VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY && typeof webpush?.setVapidDetails === 'function') {
  try {
    webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
    isWebPushConfigured = true;
    console.log('Web Push configured');
  } catch (err: any) {
    console.error('Web Push disabled due to invalid VAPID config:', err?.message || err);
  }
}

function sanitizePushSubscription(raw: unknown): Prisma.InputJsonValue | null {
  if (!raw || typeof raw !== 'object') return null;
  const sub = raw as { endpoint?: unknown; keys?: { p256dh?: unknown; auth?: unknown } };
  if (
    typeof sub.endpoint !== 'string' ||
    !sub.endpoint.startsWith('https://') ||
    typeof sub.keys?.p256dh !== 'string' ||
    typeof sub.keys?.auth !== 'string'
  ) {
    return null;
  }
  return {
    endpoint: sub.endpoint,
    keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth },
  };
}

app.use(compression());

const requireAuth = ClerkExpressRequireAuth({}) as unknown as express.RequestHandler;

// Helper: Safely extract a single string param across Express type versions
function paramStr(val: string | string[] | undefined): string {
  if (!val) return '';
  return Array.isArray(val) ? String(val[0] || '') : String(val);
}

// Helper: Resolve Clerk ID or DB UUID (USED ONLY ON PUBLIC CUSTOMER ROUTES)
async function getDbVendorId(idParam: string | string[] | undefined): Promise<string | null> {
  const cleanId = paramStr(idParam).trim();
  if (!cleanId) return null;
  if (cleanId.startsWith('user_')) {
    const vendor = await prisma.vendor.findUnique({
      where: { clerkId: cleanId },
      select: { id: true },
    });
    return vendor ? vendor.id : null;
  }
  const vendor = await prisma.vendor.findUnique({
    where: { id: cleanId },
    select: { id: true },
  });
  return vendor ? vendor.id : null;
}

// Helper: Safely decrypt legacy plaintext or encrypted UPI strings
function safeDecrypt(value: string | null | undefined): string {
  if (!value) return '';
  try {
    return decrypt(value);
  } catch {
    return value;
  }
}

// Helper: Salted scrypt PIN hashing (supports seamless upgrade from legacy 4-digit PINs)
function hashPin(pin: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pin, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPin(pin: string, stored: string): { valid: boolean; needsUpgrade: boolean } {
  if (!stored.includes(':')) {
    const a = Buffer.from(pin);
    const b = Buffer.from(stored);
    const valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    return { valid, needsUpgrade: valid };
  }
  const [salt, keyHex] = stored.split(':');
  if (!salt || !keyHex) return { valid: false, needsUpgrade: false };
  const derived = crypto.scryptSync(pin, salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  const valid = derived.length === storedBuf.length && crypto.timingSafeEqual(derived, storedBuf);
  return { valid, needsUpgrade: false };
}

// Strict Clerk-only tenant ownership middleware
async function requireVendorOwner(req: AuthedRequest, res: Response, next: NextFunction) {
  try {
    const clerkUserId = req.auth?.userId;
    if (!clerkUserId) return res.status(401).json({ error: 'Unauthorized' });

    const ownedVendor = await prisma.vendor.findUnique({
      where: { clerkId: clerkUserId },
      select: { id: true, clerkId: true },
    });

    if (!ownedVendor) {
      return res.status(403).json({ error: 'Vendor profile not initialized' });
    }

    const urlVendorId = paramStr(req.params.vendorId);
    if (urlVendorId && urlVendorId !== ownedVendor.id && urlVendorId !== ownedVendor.clerkId) {
      return res.status(403).json({ error: 'Forbidden: vendor ownership mismatch' });
    }

    req.vendorId = ownedVendor.id;
    return next();
  } catch (err) {
    return next(err);
  }
}

// Env-driven CORS (add your new custom domain to ALLOWED_ORIGINS in Render)
const defaultOrigins = [
  'http://localhost:5173',
  'http://localhost:3000',
  'https://project-r73rm.vercel.app',
];
const envOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);
const allowedOrigins = Array.from(new Set([...defaultOrigins, ...envOrigins]));

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error(`CORS blocked origin: ${origin}`));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Device-Id', 'X-Staff-Id', 'Idempotency-Key'],
  })
);

// Keep-alive probe (No auth, no DB)
app.get('/api/health', (_req, res) => {
  res.status(200).json({ ok: true, ts: Date.now() });
});

// Clerk Webhook (MUST stay before express.json() so Svix verifies raw bytes)
app.post(
  '/api/webhooks/clerk',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    const WEBHOOK_SECRET = process.env.CLERK_WEBHOOK_SECRET;
    if (!WEBHOOK_SECRET) {
      console.error('Missing CLERK_WEBHOOK_SECRET in .env');
      return res.status(500).json({ error: 'Server configuration error' });
    }

    const svix_id = req.headers['svix-id'] as string;
    const svix_timestamp = req.headers['svix-timestamp'] as string;
    const svix_signature = req.headers['svix-signature'] as string;

    if (!svix_id || !svix_timestamp || !svix_signature) {
      return res.status(400).json({ error: 'Missing Svix headers' });
    }

    const payload = req.body.toString('utf8');
    const wh = new Webhook(WEBHOOK_SECRET);
    let evt: any;

    try {
      evt = wh.verify(payload, {
        'svix-id': svix_id,
        'svix-timestamp': svix_timestamp,
        'svix-signature': svix_signature,
      });
    } catch (err: any) {
      console.error('Webhook verification failed:', err.message);
      return res.status(400).json({ error: 'Verification failed' });
    }

    if (evt.type === 'user.created') {
      const { id, email_addresses } = evt.data;
      const primaryEmail = email_addresses?.[0]?.email_address || `${id}@pending-setup.com`;

      try {
        await prisma.vendor.upsert({
          where: { clerkId: id },
          update: { email: primaryEmail },
          create: { clerkId: id, email: primaryEmail },
        });
        console.log(`Database profile synced for vendor: ${primaryEmail}`);
      } catch (error) {
        console.error('Failed to save new vendor to DB:', error);
      }
    }

    return res.status(200).json({ success: true });
  }
);

// Razorpay Webhook (MUST stay before express.json() for raw HMAC-SHA256 verification)
app.post(
  '/api/webhooks/razorpay/:vendorId',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    try {
      const dbVendorId = await getDbVendorId(req.params.vendorId);
      if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

      const ctx = await getVendorRazorpayContext(prisma, dbVendorId);
      if (!ctx?.webhookSecret) {
        return res.status(400).json({ error: 'Webhook secret not configured for this vendor' });
      }

      const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(String(req.body || ''), 'utf8');
      const signature = req.header('x-razorpay-signature');
      if (!verifyRazorpayWebhookSignature(rawBody, signature, ctx.webhookSecret)) {
        return res.status(400).json({ error: 'Invalid Razorpay webhook signature' });
      }

      const eventId = req.header('x-razorpay-event-id');
      const payload = JSON.parse(rawBody.toString('utf8'));
      const eventType = String(payload?.event || '');

      if (eventId) {
        try {
          await prisma.webhookEvent.create({ data: { id: eventId, eventType } });
        } catch (err: any) {
          if (err?.code === 'P2002') {
            return res.status(200).json({ received: true, duplicate: true });
          }
          throw err;
        }
      }

      const paymentEntity = payload?.payload?.payment?.entity;
      const orderEntity = payload?.payload?.order?.entity;
      const rzpOrderId = paymentEntity?.order_id || orderEntity?.id;

      if (rzpOrderId) {
        const dbOrder = await prisma.order.findFirst({
          where: { vendorId: dbVendorId, razorpayOrderId: String(rzpOrderId) },
          select: { id: true },
        });

        if (dbOrder) {
          if (eventType === 'payment.captured' && paymentEntity) {
            await razorpayReconciler.confirmRazorpayPayment(dbOrder.id, paymentEntity);
          } else if (eventType === 'order.paid' && paymentEntity) {
            await razorpayReconciler.confirmRazorpayPayment(dbOrder.id, paymentEntity);
          } else if (eventType === 'payment.failed') {
            await razorpayReconciler.markPaymentFailed(dbOrder.id);
          }
        }
      }

      return res.status(200).json({ received: true });
    } catch (err: any) {
      console.error('Razorpay webhook error:', err?.message || err);
      return res.status(500).json({ error: 'Webhook processing failed' });
    }
  }
);

app.use(express.json());
app.use(createCheckinRouter(prisma, [requireAuth, requireVendorOwner]));
app.use(createWave2Router(prisma, [requireAuth, requireVendorOwner], { hashPin, verifyPin }));
app.use(createWave3Router(prisma, [requireAuth, requireVendorOwner]));
app.use(createCustomersRouter(prisma));

// Auto-Seed Default Menu for empty fresh databases
async function seedDatabase() {
  try {
    const itemCount = await prisma.menuItem.count();
    if (itemCount === 0) {
      console.log('No menu items found. Injecting default menu…');
      await prisma.vendor.upsert({
        where: { id: 'spice-street-kitchen' },
        update: {},
        create: {
          id: 'spice-street-kitchen',
          clerkId: 'dummy_clerk_id_123',
          email: 'test@spicestreet.com',
          name: 'Spice Street Kitchen',
          businessType: 'Street Food',
          tier: 1,
        },
      });

      await prisma.menuItem.createMany({
        data: [
          { vendorId: 'spice-street-kitchen', name: 'Pav Bhaji', category: 'Food', price: 80, prep: '10 min', veg: true },
          { vendorId: 'spice-street-kitchen', name: 'Vada Pav', category: 'Snacks', price: 25, prep: '5 min', veg: true },
          { vendorId: 'spice-street-kitchen', name: 'Chicken Wrap', category: 'Non-veg', price: 120, prep: '12 min', veg: false },
          { vendorId: 'spice-street-kitchen', name: 'Cutting Chai', category: 'Drinks', price: 15, prep: '3 min', veg: true },
        ],
      });
    }
  } catch (err) {
    console.warn('Database initialization warning:', err);
  }
}
seedDatabase();

// --- SERVER-SIDE CART & PRICING ENGINE ---

interface VerifiedCartItem {
  menuItemId: string;
  name: string;
  category: string;
  price: number;
  qty: number;
  recipes: Array<{
    inventoryItemId: string;
    quantityUsed: number;
    inventoryItem: { id: string; name: string; unit: string; currentStock: number };
  }>;
}

async function calculateVerifiedCart(
  tx: Pick<PrismaClient, 'menuItem' | 'promo' | 'vendor' | 'order'>,
  dbVendorId: string,
  rawItems: any[],
  promoCode?: string,
  packIt = false,
  checkinParentOrderId?: string | null,
  checkinSource?: string | null,
  autoApplyPublicPromo = false
) {
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    throw Object.assign(new Error('Cart cannot be empty'), { statusCode: 400 });
  }

  const requested = rawItems.map((i) => ({
    id: i?.menuItemId || i?.id ? String(i.menuItemId || i.id) : null,
    name: i?.name ? String(i.name).trim() : '',
    qty: Math.floor(Number(i?.qty)),
  }));

  if (requested.some((r) => !Number.isFinite(r.qty) || r.qty <= 0 || r.qty > 20)) {
    throw Object.assign(new Error('Invalid item quantity'), { statusCode: 400 });
  }

  const ids = requested.map((r) => r.id).filter((x): x is string => Boolean(x));
  const names = requested.filter((r) => !r.id && r.name).map((r) => r.name);

  const dbItems = await tx.menuItem.findMany({
    where: {
      vendorId: dbVendorId,
      available: true,
      OR: [
        ...(ids.length ? [{ id: { in: ids } }] : []),
        ...(names.length ? [{ name: { in: names, mode: 'insensitive' as const } }] : []),
      ],
    },
    include: {
      recipes: { include: { inventoryItem: true } },
    },
  });

  const verifiedItems: VerifiedCartItem[] = requested.map((reqItem) => {
    const match = reqItem.id
      ? dbItems.find((d) => d.id === reqItem.id)
      : dbItems.find((d) => d.name.toLowerCase() === reqItem.name.toLowerCase());

    if (!match) {
      throw Object.assign(
        new Error(`Item "${reqItem.name || reqItem.id}" is unavailable or invalid`),
        { statusCode: 400 }
      );
    }

    return {
      menuItemId: match.id,
      name: match.name,
      category: match.category,
      price: Number(match.price),
      qty: reqItem.qty,
      recipes: match.recipes.map((r) => ({
        inventoryItemId: r.inventoryItemId,
        quantityUsed: Number(r.quantityUsed),
        inventoryItem: {
          id: r.inventoryItem.id,
          name: r.inventoryItem.name,
          unit: r.inventoryItem.unit,
          currentStock: Number(r.inventoryItem.currentStock),
        },
      })),
    };
  });

  const subtotal = verifiedItems.reduce((sum, item) => sum + item.price * item.qty, 0);
  let discountAmount = 0;
  let appliedPromo: { id: string; code: string; maxUses: number | null } | null = null;

  const computePromoDiscount = (promo: {
    type: string;
    value: number;
    applyTo: string;
  }): number => {
    let eligibleTotal = subtotal;
    if (promo.applyTo !== 'ALL') {
      eligibleTotal = verifiedItems
        .filter((item) => item.category === promo.applyTo || item.name === promo.applyTo)
        .reduce((sum, item) => sum + item.price * item.qty, 0);
      if (eligibleTotal === 0) return 0;
    }
    if (promo.type === 'FLAT') return Math.round(Math.min(promo.value, eligibleTotal));
    if (promo.type === 'PERCENTAGE' || promo.type === 'Percentage discount (%)') {
      return Math.round((eligibleTotal * promo.value) / 100);
    }
    return 0;
  };

  const todayIst = getIstDateKey(new Date());

  if (promoCode && String(promoCode).trim()) {
    const cleanCode = String(promoCode).trim().toUpperCase();
    const promo = await tx.promo.findFirst({
      where: { vendorId: dbVendorId, code: cleanCode },
    });

    if (!promo || !promo.isActive) {
      throw Object.assign(new Error('Invalid or inactive promo code.'), { statusCode: 400 });
    }
    if (subtotal < promo.minOrderValue) {
      const shortfall = Math.ceil(promo.minOrderValue - subtotal);
      throw Object.assign(
        new Error(`Add ₹${shortfall} more to use ${promo.code} (min ₹${promo.minOrderValue}).`),
        { statusCode: 400 }
      );
    }
    if (promo.expiresAt && todayIst > getIstDateKey(promo.expiresAt)) {
      throw Object.assign(new Error('This promo code has expired.'), { statusCode: 400 });
    }
    if (promo.maxUses !== null && promo.currentUses >= promo.maxUses) {
      throw Object.assign(new Error('Usage limit reached.'), { statusCode: 400 });
    }

    const computed = computePromoDiscount(promo);
    if (promo.applyTo !== 'ALL' && computed === 0) {
      throw Object.assign(new Error(`This code only applies to ${promo.applyTo}.`), { statusCode: 400 });
    }
    discountAmount = computed;
    appliedPromo = { id: promo.id, code: promo.code, maxUses: promo.maxUses };
  } else if (autoApplyPublicPromo) {
    // BE-29: Auto-apply the best eligible public promo even if client passed no code
    const activePromos = await tx.promo.findMany({
      where: { vendorId: dbVendorId, isActive: true },
    });
    let bestDiscount = 0;
    let bestPromo: { id: string; code: string; maxUses: number | null } | null = null;
    for (const p of activePromos) {
      if (subtotal < p.minOrderValue) continue;
      if (p.expiresAt && todayIst > getIstDateKey(p.expiresAt)) continue;
      if (p.maxUses !== null && p.currentUses >= p.maxUses) continue;
      const amt = computePromoDiscount(p);
      if (amt > bestDiscount) {
        bestDiscount = amt;
        bestPromo = { id: p.id, code: p.code, maxUses: p.maxUses };
      }
    }
    if (bestPromo && bestDiscount > 0) {
      discountAmount = bestDiscount;
      appliedPromo = bestPromo;
    }
  }

  let checkinOfferDiscount = 0;

  if (
    checkinSource === 'off' &&
    typeof checkinParentOrderId === 'string' &&
    checkinParentOrderId.trim()
  ) {
    const twelveHoursAgo = new Date(Date.now() - 12 * 60 * 60 * 1000);
    const [vendorRow, parentOrder, priorRedemption] = await Promise.all([
      tx.vendor.findUnique({
        where: { id: dbVendorId },
        select: { checkinConfig: true },
      }),
      tx.order.findFirst({
        where: {
          id: checkinParentOrderId.trim(),
          vendorId: dbVendorId,
          offerSentAt: { gte: twelveHoursAgo },
        },
        select: { id: true },
      }),
      tx.order.findFirst({
        where: {
          vendorId: dbVendorId,
          checkinParentOrderId: checkinParentOrderId.trim(),
          checkinSource: 'off',
        },
        select: { id: true },
      }),
    ]);

    if (parentOrder && !priorRedemption && vendorRow?.checkinConfig) {
      const cfg = mergeCheckinConfig(vendorRow.checkinConfig);
      if (cfg.enabled && cfg.offerItemId) {
        const offeredLine = verifiedItems.find((i) => i.menuItemId === cfg.offerItemId);
        if (offeredLine && cfg.offerPrice < offeredLine.price) {
          // Apply offer price to 1 unit per sent offer
          checkinOfferDiscount = Math.round(offeredLine.price - cfg.offerPrice);
        }
      }
    }
  }

  const packingFee = packIt ? PACKING_FEE_INR : 0;
  const finalTotal = Math.max(
    0,
    Math.round(subtotal - discountAmount - checkinOfferDiscount + packingFee)
  );
  return {
    verifiedItems,
    subtotal,
    discountAmount,
    checkinOfferDiscount,
    packingFee,
    finalTotal,
    appliedPromo,
  };
}

const ALLOWED_INVENTORY_UNITS = new Set([
  'g', 'kg', 'ml', 'l', 'pcs', 'pc', 'plate', 'cup', 'tbsp', 'tsp', 'pack', 'box',
]);

function getIstDateKey(date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(date);
}

// Atomic daily token generator (safe even for 2 simultaneous orders at 00:00 IST)
async function allocateDailyToken(tx: Prisma.TransactionClient, vendorId: string): Promise<number> {
  const dateKey = getIstDateKey();
  const rows = await tx.$queryRaw<Array<{ lastToken: number }>>`
    INSERT INTO "VendorDailyCounter" ("vendorId", "dateKey", "lastToken")
    VALUES (${vendorId}, ${dateKey}, 1)
    ON CONFLICT ("vendorId", "dateKey")
    DO UPDATE SET "lastToken" = "VendorDailyCounter"."lastToken" + 1
    RETURNING "lastToken"
  `;
  return Number(rows[0].lastToken);
}

export interface StockShortageAlert {
  inventoryId: string;
  name: string;
  unit: string;
  required: number;
  availableBefore: number;
  remainingAfter: number;
  deficit: number;
  status: 'INSUFFICIENT' | 'OUT_OF_STOCK';
}

// Non-blocking stock deduction: never rejects orders, never auto-hides dishes,
// and returns a fresh alert on EVERY order that hits low/zero stock.
async function deductInventoryAndAuto86(
  tx: Prisma.TransactionClient,
  vendorId: string,
  verifiedItems: VerifiedCartItem[]
): Promise<StockShortageAlert[]> {
  const ingredientDemand = new Map<
    string,
    { name: string; unit: string; totalNeeded: number }
  >();

  for (const dish of verifiedItems) {
    for (const recipe of dish.recipes) {
      if (!Number.isFinite(recipe.quantityUsed) || recipe.quantityUsed <= 0) continue;
      const qtyUsed = recipe.quantityUsed * dish.qty;
      const existing = ingredientDemand.get(recipe.inventoryItemId);
      if (existing) {
        existing.totalNeeded += qtyUsed;
      } else {
        ingredientDemand.set(recipe.inventoryItemId, {
          name: recipe.inventoryItem.name,
          unit: recipe.inventoryItem.unit,
          totalNeeded: qtyUsed,
        });
      }
    }
  }

  // Deterministic lock order prevents PostgreSQL deadlocks under concurrent orders
  const sortedEntries = [...ingredientDemand.entries()].sort(([a], [b]) => a.localeCompare(b));
  const stockAlerts: StockShortageAlert[] = [];

  for (const [inventoryId, demand] of sortedEntries) {
    const deducted = await tx.inventoryItem.updateMany({
      where: {
        id: inventoryId,
        vendorId,
        currentStock: { gte: demand.totalNeeded },
      },
      data: {
        currentStock: { decrement: demand.totalNeeded },
      },
    });

    if (deducted.count === 1) {
      // Stock covered the order — still alert if this order just emptied it to 0
      const updated = await tx.inventoryItem.findFirst({
        where: { id: inventoryId, vendorId },
        select: { currentStock: true },
      });
      const remaining = updated ? Number(updated.currentStock) : 0;
      if (remaining <= 0) {
        stockAlerts.push({
          inventoryId,
          name: demand.name,
          unit: demand.unit,
          required: demand.totalNeeded,
          availableBefore: demand.totalNeeded,
          remainingAfter: 0,
          deficit: 0,
          status: 'OUT_OF_STOCK',
        });
      }
    } else {
      // Stock was insufficient or already 0 — clamp to 0, allow order, fire alert every time
      const latest = await tx.inventoryItem.findFirst({
        where: { id: inventoryId, vendorId },
        select: { currentStock: true },
      });
      const availableBefore = latest ? Math.max(0, Number(latest.currentStock)) : 0;

      await tx.inventoryItem.updateMany({
        where: { id: inventoryId, vendorId },
        data: { currentStock: 0 },
      });

      stockAlerts.push({
        inventoryId,
        name: demand.name,
        unit: demand.unit,
        required: demand.totalNeeded,
        availableBefore,
        remainingAfter: 0,
        deficit: Number(Math.max(0, demand.totalNeeded - availableBefore).toFixed(2)),
        status: 'INSUFFICIENT',
      });
    }
  }

  return stockAlerts;
}

const razorpayReconciler = createRazorpayReconciler(prisma, {
  allocateDailyToken,
  allocateFyBillNo,
  deductInventoryAndAuto86,
});

setInterval(() => {
  razorpayReconciler.sweepExpiredRazorpayOrders();
}, 5 * 60 * 1000);

// --- SETTINGS & PROFILE ROUTES ---

// 1. Authenticated Vendor Bootstrap (Replaces unauthenticated auto-create)
app.get('/api/vendor/me', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const clerkUserId = req.auth?.userId;
    if (!clerkUserId) return res.status(401).json({ error: 'Unauthorized' });

    const vendor = await prisma.vendor.upsert({
      where: { clerkId: clerkUserId },
      update: {},
      create: {
        clerkId: clerkUserId,
        name: 'My Restaurant',
        businessType: 'Street Stall',
        email: `${clerkUserId}@pending-setup.com`,
      },
      select: {
        id: true,
        name: true,
        businessType: true,
        address: true,
        customerLinks: true,
        email: true,
        logoUrl: true,
        dashboardLogoUrl: true,
        useLogoAsHeader: true,
        masterPin: true,
      },
    });

    const { masterPin, ...safeVendor } = vendor;
    return res.json({ ...safeVendor, hasMasterPin: Boolean(masterPin) });
  } catch {
    return res.status(500).json({ error: 'Failed to load vendor session' });
  }
});

// 2. Public Storefront Profile (Read-only, public branding fields ONLY — no PIN/email/clerkId)
app.get('/api/vendors/:vendorId/profile', async (req, res) => {
  try {
    const dbVendorId = await getDbVendorId(req.params.vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor profile not found' });

    const vendor = await prisma.vendor.findUnique({
      where: { id: dbVendorId },
      select: {
        id: true,
        name: true,
        businessType: true,
        logoUrl: true,
        bannerUrl: true,
        useLogoAsHeader: true,
        accentColor: true,
        themeMode: true,
        fontFamily: true,
        buttonRoundness: true,
        showOfferStrip: true,
        offerText: true,
        customerLinks: true,
      },
    });

    if (!vendor) return res.status(404).json({ error: 'Vendor profile not found' });
    return res.json(vendor);
  } catch {
    return res.status(500).json({ error: 'Failed to fetch vendor profile' });
  }
});

// 3. Update Vendor Profile (Owner-Scoped)
app.patch('/api/vendors/:vendorId/profile', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const { name, businessType, address, customerLinks, useLogoAsHeader, logoUrl, dashboardLogoUrl } = req.body;

    const cleanLinks = Array.isArray(customerLinks)
      ? customerLinks
          .map((u: unknown) => (typeof u === 'string' ? u.trim() : ''))
          .filter((u: string) => /^https?:\/\//i.test(u))
          .slice(0, 3)
      : undefined;

    const updatedVendor = await prisma.vendor.update({
      where: { id: req.vendorId! },
      data: {
        name,
        businessType,
        address,
        useLogoAsHeader,
        logoUrl,
        dashboardLogoUrl,
        ...(cleanLinks !== undefined ? { customerLinks: cleanLinks } : {}),
      },
      select: {
        id: true,
        name: true,
        businessType: true,
        address: true,
        customerLinks: true,
        useLogoAsHeader: true,
        logoUrl: true,
        dashboardLogoUrl: true,
      },
    });
    return res.json(updatedVendor);
  } catch {
    return res.status(500).json({ error: 'Failed to update store profile' });
  }
});

// 4. Set or Update Owner PIN (Salted scrypt + weak-PIN rejection)
app.post('/api/vendors/:vendorId/pin', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const pin = String(req.body.pin || '');
    if (!/^\d{4}$/.test(pin)) {
      return res.status(400).json({ error: 'PIN must be exactly 4 digits' });
    }
    if (isWeakPin(pin)) {
      return res.status(400).json({ error: 'Choose a less obvious 4-digit PIN' });
    }
    await prisma.vendor.update({
      where: { id: req.vendorId! },
      data: { masterPin: hashPin(pin) },
    });
    clearPinFailures(`owner:${req.vendorId!}`);
    return res.json({ success: true, message: 'Owner PIN securely updated' });
  } catch {
    return res.status(500).json({ error: 'Failed to update PIN' });
  }
});

// 5. Verify Owner PIN (Hashed + brute-force rate-limited)
app.post('/api/vendors/:vendorId/pin/verify', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const rateKey = `owner:${req.vendorId!}`;
    const limit = checkPinRateLimit(rateKey);
    if (limit.blocked) {
      return res.status(429).json({
        success: false,
        error: `Too many wrong tries. Wait ${Math.ceil(limit.retryAfterSec / 60)} min.`,
        retryAfterSec: limit.retryAfterSec,
      });
    }

    const pin = String(req.body.pin || '');
    const vendor = await prisma.vendor.findUnique({
      where: { id: req.vendorId! },
      select: { masterPin: true },
    });
    if (!vendor) return res.status(404).json({ error: 'Vendor not found' });
    if (!vendor.masterPin) return res.json({ success: true, isSetupRequired: true });

    const { valid, needsUpgrade } = verifyPin(pin, vendor.masterPin);
    if (!valid) {
      const failState = recordPinFailure(rateKey);
      return res.status(failState.locked ? 429 : 401).json({
        success: false,
        error: failState.locked
          ? 'Too many wrong tries. Locked for 15 minutes.'
          : `Incorrect PIN (${failState.remaining} tries left)`,
      });
    }

    clearPinFailures(rateKey);
    if (needsUpgrade) {
      await prisma.vendor.update({
        where: { id: req.vendorId! },
        data: { masterPin: hashPin(pin) },
      });
    }
    return res.json({ success: true });
  } catch {
    return res.status(500).json({ error: 'Failed to verify PIN' });
  }
});

app.get('/api/vendors/:vendorId/float', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const todayKey = getIstDateKey();
    const vendor = await prisma.vendor.findUnique({
      where: { id: req.vendorId! },
      select: { cashFloat: true, cashFloatDate: true },
    });
    if (!vendor) return res.status(404).json({ error: 'Vendor not found' });

    const amount = Number(vendor.cashFloat || 0);
    return res.json({ amount, dateKey: vendor.cashFloatDate || todayKey });
  } catch {
    return res.status(500).json({ error: 'Failed to load cash float' });
  }
});

app.put('/api/vendors/:vendorId/float', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const amount = Number(req.body.amount);
    if (!Number.isFinite(amount) || amount < 0 || amount > 1000000) {
      return res.status(400).json({ error: 'Cash float must be a valid non-negative amount' });
    }
    const todayKey = getIstDateKey();
    const rounded = Math.round(amount);

    await prisma.vendor.update({
      where: { id: req.vendorId! },
      data: { cashFloat: rounded, cashFloatDate: todayKey },
    });
    return res.json({ success: true, amount: rounded, dateKey: todayKey });
  } catch {
    return res.status(500).json({ error: 'Failed to save cash float' });
  }
});

// --- INVENTORY & DAILY EXPENSES ---

app.get('/api/vendors/:vendorId/expenses', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const requestedDays = Number(req.query.days);
    const days =
      Number.isFinite(requestedDays) && requestedDays > 0
        ? Math.min(Math.floor(requestedDays), 365)
        : 30;
    const since = new Date(Date.now() - (days + 1) * 86400000);

    const expenses = await prisma.dailyExpense.findMany({
      where: {
        vendorId: req.vendorId!,
        date: { gte: since },
      },
      orderBy: { date: 'desc' },
    });
    return res.json({ expenses });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch expenses' });
  }
});

app.post('/api/vendors/:vendorId/expenses', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const amount = Number(req.body.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ error: 'Expense amount must be a positive number' });
    }
    const newExpense = await prisma.dailyExpense.create({
      data: {
        vendorId: req.vendorId!,
        amount,
        category: req.body.category || 'Raw Materials',
        description: req.body.description || '',
      },
    });
    return res.status(201).json(newExpense);
  } catch {
    return res.status(500).json({ error: 'Failed to log inventory expense' });
  }
});

// BE-2: Delete a wrong cash entry + immutable audit log
app.delete('/api/vendors/:vendorId/expenses/:expenseId', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const expenseId = paramStr(req.params.expenseId);
    const staffId = req.header('x-staff-id') || null;

    const deleted = await prisma.$transaction(async (tx) => {
      const existing = await tx.dailyExpense.findFirst({
        where: { id: expenseId, vendorId: req.vendorId! },
      });
      if (!existing) return null;

      await tx.dailyExpense.delete({ where: { id: existing.id } });
      await logVendorAction(tx, {
        vendorId: req.vendorId!,
        type: 'EXPENSE_DELETE',
        actorId: req.auth?.userId ?? null,
        staffId,
        amount: existing.amount,
        text: existing.description || existing.category,
        meta: { expenseId: existing.id, category: existing.category },
      });
      return existing;
    });

    if (!deleted) return res.status(404).json({ error: 'Expense not found' });
    return res.json({ success: true, id: deleted.id });
  } catch {
    return res.status(500).json({ error: 'Failed to delete expense' });
  }
});

// BE-1 (+ BE-20 fields): Save nightly day-close record on the server
app.post('/api/vendors/:vendorId/day-close', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const {
      date,
      skipped,
      counted,
      expected,
      difference,
      notes,
      coins,
      floatForTomorrow,
      sales,
      spent,
      leftovers,
      soldOutAt,
      specialDay,
    } = req.body;

    const dateKey =
      typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date.trim())
        ? date.trim()
        : getIstDateKey();

    const numExpected = Number(expected || 0);
    const numCounted = skipped || counted === null || counted === undefined ? null : Number(counted);
    const numDiff =
      skipped || difference === null || difference === undefined
        ? numCounted === null
          ? null
          : numCounted - numExpected
        : Number(difference);
    const numFloat = Number(floatForTomorrow);
    const safeFloat = Number.isFinite(numFloat) && numFloat >= 0 ? Math.round(numFloat) : 0;

    const record = await prisma.$transaction(async (tx) => {
      const saved = await tx.dayClose.upsert({
        where: { vendorId_dateKey: { vendorId: req.vendorId!, dateKey } },
        update: {
          skipped: Boolean(skipped),
          counted: Number.isFinite(numCounted) ? numCounted : null,
          expected: Number.isFinite(numExpected) ? numExpected : 0,
          difference: Number.isFinite(numDiff) ? numDiff : null,
          notes: notes ?? Prisma.DbNull,
          coins: skipped || coins === null || coins === undefined ? null : Number(coins) || 0,
          floatForTomorrow: safeFloat,
          sales: Number(sales) || 0,
          spent: Number(spent) || 0,
          leftovers: leftovers ?? Prisma.DbNull,
          soldOutAt: soldOutAt ?? Prisma.DbNull,
          specialDay: typeof specialDay === 'string' && specialDay.trim() ? specialDay.trim().slice(0, 60) : null,
        },
        create: {
          vendorId: req.vendorId!,
          dateKey,
          skipped: Boolean(skipped),
          counted: Number.isFinite(numCounted) ? numCounted : null,
          expected: Number.isFinite(numExpected) ? numExpected : 0,
          difference: Number.isFinite(numDiff) ? numDiff : null,
          notes: notes ?? Prisma.DbNull,
          coins: skipped || coins === null || coins === undefined ? null : Number(coins) || 0,
          floatForTomorrow: safeFloat,
          sales: Number(sales) || 0,
          spent: Number(spent) || 0,
          leftovers: leftovers ?? Prisma.DbNull,
          soldOutAt: soldOutAt ?? Prisma.DbNull,
          specialDay: typeof specialDay === 'string' && specialDay.trim() ? specialDay.trim().slice(0, 60) : null,
        },
      });

      if (Number.isFinite(numFloat) && numFloat >= 0) {
        await tx.vendor.update({
          where: { id: req.vendorId! },
          data: { cashFloat: safeFloat, cashFloatDate: dateKey },
        });
      }

      await logVendorAction(tx, {
        vendorId: req.vendorId!,
        type: 'DAY_CLOSE',
        actorId: req.auth?.userId ?? null,
        staffId: req.header('x-staff-id') || null,
        amount: numCounted,
        text: skipped ? 'Day closed (count skipped)' : `Day closed (${dateKey})`,
        meta: { dateKey, diff: numDiff ?? 0, expected: numExpected, counted: numCounted },
      });

      return saved;
    });

    return res.json({ success: true, dayClose: record });
  } catch (err: any) {
    console.error('Day close error:', err?.message || err);
    return res.status(500).json({ error: 'Failed to save day close' });
  }
});

app.get('/api/vendors/:vendorId/day-close', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const closings = await prisma.dayClose.findMany({
      where: { vendorId: req.vendorId! },
      orderBy: { dateKey: 'desc' },
      take: 30,
    });
    return res.json({ closings });
  } catch {
    return res.status(500).json({ error: 'Failed to load day closes' });
  }
});

app.get('/api/vendors/:vendorId/profit/today', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const startOfToday = new Date();
    startOfToday.setHours(0, 0, 0, 0);

    const [todaysOrders, todaysExpenses] = await Promise.all([
      prisma.order.aggregate({
        where: { vendorId: req.vendorId!, createdAt: { gte: startOfToday }, kitchenStatus: 'completed' },
        _sum: { total: true },
      }),
      prisma.dailyExpense.findMany({
        where: { vendorId: req.vendorId!, date: { gte: startOfToday } },
        orderBy: { date: 'desc' },
      }),
    ]);

    const grossRevenue = todaysOrders._sum.total || 0;
    const totalCost = todaysExpenses.reduce((sum, exp) => sum + exp.amount, 0);
    return res.json({
      success: true,
      grossRevenue,
      totalCost,
      netProfit: grossRevenue - totalCost,
      expensesList: todaysExpenses,
    });
  } catch {
    return res.status(500).json({ error: 'Failed to calculate daily profit' });
  }
});

// --- INVENTORY & RECIPES MANAGEMENT ---

app.get('/api/vendors/:vendorId/inventory', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const items = await prisma.inventoryItem.findMany({
      where: { vendorId: req.vendorId! },
      orderBy: { name: 'asc' },
    });
    return res.json({ items });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch inventory' });
  }
});

app.post('/api/vendors/:vendorId/inventory', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const unit = String(req.body.unit || '').trim().toLowerCase();
    const currentStock = Number(req.body.currentStock ?? 0);
    const minAlert = Number(req.body.minAlert ?? 0);
    const costPerUnit = Number(req.body.costPerUnit ?? 0);
    const hasPurchaseCost =
      req.body.totalPurchaseCost !== undefined &&
      req.body.totalPurchaseCost !== null &&
      req.body.totalPurchaseCost !== '';
    const totalPurchaseCost = hasPurchaseCost ? Number(req.body.totalPurchaseCost) : 0;

    if (!name || name.length > 120) {
      return res.status(400).json({ error: 'Inventory item name is required (max 120 chars)' });
    }
    if (!ALLOWED_INVENTORY_UNITS.has(unit)) {
      return res.status(400).json({ error: `Unsupported unit "${unit}"` });
    }
    if (!Number.isFinite(currentStock) || currentStock < 0) {
      return res.status(400).json({ error: 'Current stock must be a non-negative number' });
    }
    if (!Number.isFinite(minAlert) || minAlert < 0) {
      return res.status(400).json({ error: 'Minimum alert threshold must be a non-negative number' });
    }
    if (!Number.isFinite(costPerUnit) || costPerUnit < 0) {
      return res.status(400).json({ error: 'Cost per unit must be a non-negative number' });
    }
    if (!Number.isFinite(totalPurchaseCost) || totalPurchaseCost < 0) {
      return res.status(400).json({ error: 'Total purchase cost must be a non-negative number' });
    }

    const result = await prisma.$transaction(async (tx) => {
      const item = await tx.inventoryItem.create({
        data: {
          vendorId: req.vendorId!,
          name,
          unit,
          currentStock,
          minAlert,
          costPerUnit,
        },
      });

      if (totalPurchaseCost > 0) {
        await tx.dailyExpense.create({
          data: {
            vendorId: req.vendorId!,
            description: `Initial Stock: ${item.name} (${currentStock} ${unit})`,
            amount: totalPurchaseCost,
            category: 'INVENTORY_PURCHASE',
            date: new Date(),
          },
        });
      }
      return item;
    });
    return res.status(201).json({ success: true, item: result });
  } catch (error: any) {
    if (error?.code === 'P2002') {
      return res.status(409).json({ error: 'An inventory item with this name already exists' });
    }
    return res.status(500).json({ error: 'Failed to register inventory item' });
  }
});

app.post('/api/vendors/:vendorId/menu/:itemId/recipe', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const menuItemId = paramStr(req.params.itemId);
    if (!Array.isArray(req.body.ingredients)) {
      return res.status(400).json({ error: 'ingredients must be an array' });
    }

    const parsedIngredients: Array<{ inventoryItemId: string; quantityUsed: number }> = [];
    const seenIds = new Set<string>();

    for (const raw of req.body.ingredients) {
      const inventoryItemId = String(raw?.inventoryItemId || '').trim();
      const quantityUsed = Number(raw?.quantityUsed);

      if (!inventoryItemId) {
        return res.status(400).json({ error: 'Each ingredient must include inventoryItemId' });
      }
      if (!Number.isFinite(quantityUsed) || quantityUsed <= 0) {
        return res.status(400).json({ error: 'Recipe quantityUsed must be a positive finite number' });
      }
      if (seenIds.has(inventoryItemId)) {
        return res.status(400).json({ error: 'Duplicate ingredient in recipe' });
      }
      seenIds.add(inventoryItemId);
      parsedIngredients.push({ inventoryItemId, quantityUsed });
    }

    const dish = await prisma.menuItem.findFirst({
      where: { id: menuItemId, vendorId: req.vendorId! },
      select: { id: true },
    });
    if (!dish) return res.status(404).json({ error: 'Menu item not found' });

    const invIds = [...seenIds];
    if (invIds.length > 0) {
      const ownedCount = await prisma.inventoryItem.count({
        where: { id: { in: invIds }, vendorId: req.vendorId! },
      });
      if (ownedCount !== invIds.length) {
        return res.status(403).json({ error: 'One or more ingredients do not belong to your stall' });
      }
    }

    await prisma.$transaction(async (tx) => {
      await tx.recipeItem.deleteMany({ where: { menuItemId } });
      if (parsedIngredients.length > 0) {
        await tx.recipeItem.createMany({
          data: parsedIngredients.map((ing) => ({
            menuItemId,
            inventoryItemId: ing.inventoryItemId,
            quantityUsed: ing.quantityUsed,
          })),
        });
      }
    });

    return res.json({ success: true, message: 'Recipe configuration saved' });
  } catch {
    return res.status(500).json({ error: 'Failed to link recipe ingredients' });
  }
});

app.get('/api/vendors/:vendorId/menu/:itemId/recipe', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const menuItemId = paramStr(req.params.itemId);
    const dish = await prisma.menuItem.findFirst({
      where: { id: menuItemId, vendorId: req.vendorId! },
      select: { id: true },
    });
    if (!dish) return res.status(404).json({ error: 'Menu item not found' });

    const recipe = await prisma.recipeItem.findMany({
      where: { menuItemId },
      include: { inventoryItem: true },
    });
    return res.json({ recipe });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch recipe configuration' });
  }
});

app.post('/api/vendors/:vendorId/inventory/:itemId/restock', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const itemId = paramStr(req.params.itemId);
    const qty = Number(req.body.quantityToAdd);
    const cost = Number(req.body.totalPurchaseCost);
    if (!Number.isFinite(qty) || qty <= 0) {
      return res.status(400).json({ error: 'Invalid quantity' });
    }

    const updatedItem = await prisma.$transaction(async (tx) => {
      const item = await tx.inventoryItem.findFirst({
        where: { id: itemId, vendorId: req.vendorId! },
      });
      if (!item) throw Object.assign(new Error('Ingredient not found'), { statusCode: 404 });

      const newCostPerUnit = cost > 0 ? cost / qty : item.costPerUnit;
      const resUpdate = await tx.inventoryItem.updateMany({
        where: { id: itemId, vendorId: req.vendorId! },
        data: { currentStock: { increment: qty }, costPerUnit: newCostPerUnit },
      });
      if (resUpdate.count !== 1) throw Object.assign(new Error('Ingredient not found'), { statusCode: 404 });

      if (cost > 0) {
        await tx.dailyExpense.create({
          data: {
            vendorId: req.vendorId!,
            amount: cost,
            category: 'Raw Materials',
            description: `Refilled ${qty} ${item.unit} of ${item.name}`,
          },
        });
      }

      const linkedRecipes = await tx.recipeItem.findMany({
        where: { inventoryItemId: itemId },
        select: { menuItemId: true },
      });

      for (const link of linkedRecipes) {
        const fullRecipe = await tx.recipeItem.findMany({
          where: { menuItemId: link.menuItemId },
          include: { inventoryItem: true },
        });
        if (fullRecipe.every((r) => r.inventoryItem.currentStock >= r.quantityUsed)) {
          await tx.menuItem.updateMany({
            where: { id: link.menuItemId, vendorId: req.vendorId! },
            data: { available: true },
          });
        }
      }

      return tx.inventoryItem.findFirst({ where: { id: itemId, vendorId: req.vendorId! } });
    });

    return res.json(updatedItem);
  } catch (error: any) {
    if (error.statusCode) return res.status(error.statusCode).json({ error: error.message });
    return res.status(500).json({ error: 'Failed to refill stock' });
  }
});

// --- PAYMENT DATA ROUTES ---

app.post('/api/vendors/:vendorId/payment', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const {
      paymentType,
      upiId,
      qrImagePath,
      razorpayKeyId,
      razorpayKeySecret,
      razorpayWebhookSecret,
      isActive,
    } = req.body;

    const cleanUpi = typeof upiId === 'string' ? upiId.trim() : '';
    const cleanRzpKey = typeof razorpayKeyId === 'string' ? razorpayKeyId.trim() : '';
    if (cleanUpi && !isValidUpiId(cleanUpi)) {
      return res.status(400).json({ error: 'Invalid UPI ID format (e.g. name@okaxis)' });
    }
    if (cleanRzpKey && !isValidRazorpayKeyId(cleanRzpKey)) {
      return res.status(400).json({ error: 'Invalid Razorpay Key ID (must start with rzp_test_ or rzp_live_)' });
    }

    const trimmedSecret = typeof razorpayKeySecret === 'string' ? razorpayKeySecret.trim() : '';
    const secureSecret = trimmedSecret ? encrypt(trimmedSecret) : undefined;
    const trimmedWebhookSecret =
      typeof razorpayWebhookSecret === 'string' ? razorpayWebhookSecret.trim() : '';
    const secureWebhookSecret = trimmedWebhookSecret ? encrypt(trimmedWebhookSecret) : undefined;
    const secureUpi = cleanUpi ? encrypt(cleanUpi) : '';

    await prisma.paymentData.upsert({
      where: { vendorId: req.vendorId! },
      update: {
        paymentType,
        upiId: secureUpi,
        qrImagePath,
        razorpayKeyId: cleanRzpKey,
        ...(secureSecret ? { razorpayKeySecret: secureSecret } : {}),
        ...(secureWebhookSecret ? { razorpayWebhookSecret: secureWebhookSecret } : {}),
        isActive,
      },
      create: {
        vendorId: req.vendorId!,
        paymentType: paymentType || 'UPI',
        upiId: secureUpi,
        qrImagePath: qrImagePath || '',
        razorpayKeyId: cleanRzpKey,
        razorpayKeySecret: secureSecret || '',
        razorpayWebhookSecret: secureWebhookSecret || '',
        isActive: isActive ?? true,
      },
    });
    return res.json({ success: true });
  } catch {
    return res.status(500).json({ error: 'Failed to save payment data' });
  }
});

app.get('/api/vendors/:vendorId/payment', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const paymentData = await prisma.paymentData.findUnique({
      where: { vendorId: req.vendorId! },
    });
    if (!paymentData) return res.status(404).json({ error: 'Payment data not found' });

    return res.json({
      paymentType: paymentData.paymentType,
      upiId: safeDecrypt(paymentData.upiId),
      qrImagePath: paymentData.qrImagePath,
      razorpayKeyId: paymentData.razorpayKeyId,
      hasRazorpaySecret: Boolean(paymentData.razorpayKeySecret),
      isActive: paymentData.isActive,
      hasRazorpayWebhookSecret: Boolean(paymentData.razorpayWebhookSecret),
    });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch payment data' });
  }
});

// Public: Create Razorpay Order (DB-computed amount including promo & ₹10 packing fee)
app.post('/api/checkout/razorpay', async (req, res) => {
  try {
    const {
      vendorId,
      items,
      promoCode,
      packIt,
      checkinParentOrderId,
      checkinSource,
    } = req.body;
    if (!vendorId || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'vendorId and cart items are required' });
    }

    const dbVendorId = await getDbVendorId(vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const { finalTotal } = await calculateVerifiedCart(
      prisma,
      dbVendorId,
      items,
      promoCode,
      Boolean(packIt),
      checkinParentOrderId,
      checkinSource
    );
    if (finalTotal <= 0) {
      return res.status(400).json({ error: 'Order total must be greater than ₹0 for Razorpay' });
    }

    const paymentData = await prisma.paymentData.findUnique({
      where: { vendorId: dbVendorId },
    });
    if (!paymentData || !paymentData.razorpayKeyId || !paymentData.razorpayKeySecret) {
      return res.status(400).json({ error: 'Restaurant has not configured Razorpay correctly.' });
    }

    const razorpay = new Razorpay({
      key_id: paymentData.razorpayKeyId,
      key_secret: decrypt(paymentData.razorpayKeySecret),
    });

    const order = await razorpay.orders.create({
      amount: Math.round(finalTotal * 100),
      currency: 'INR',
      receipt: `rcpt_${dbVendorId.slice(0, 8)}_${Date.now()}`,
    });

    return res.json({ ...order, verifiedTotal: finalTotal });
  } catch (error: any) {
    if (error.statusCode === 400) return res.status(400).json({ error: error.message });
    return res.status(500).json({ error: 'Failed to create Razorpay order' });
  }
});

// Public: Phase B1 — Create PENDING Order + Razorpay Order BEFORE opening checkout modal
app.post('/api/checkout/razorpay/init', async (req, res) => {
  try {
    const {
      vendorId,
      tableId,
      customerName,
      customerPhone,
      customerNote,
      items,
      promoCode,
      packIt,
      pushSubscription,
      checkinParentOrderId,
      checkinSource,
    } = req.body;

    if (!vendorId || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'vendorId and cart items are required' });
    }

    const dbVendorId = await getDbVendorId(vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const ctx = await getVendorRazorpayContext(prisma, dbVendorId);
    if (!ctx) {
      return res.status(400).json({ error: 'Restaurant has not configured Razorpay correctly.' });
    }

    const validPushSub = sanitizePushSubscription(pushSubscription);
    const cleanNote =
      typeof customerNote === 'string' && customerNote.trim()
        ? customerNote.trim().slice(0, 200)
        : null;
    const validCheckinSource =
      checkinSource === 'rem' || checkinSource === 'off' ? checkinSource : null;
    let verifiedParentOrderId: string | null = null;
    if (typeof checkinParentOrderId === 'string' && checkinParentOrderId.trim()) {
      const parent = await prisma.order.findFirst({
        where: { id: checkinParentOrderId.trim(), vendorId: dbVendorId },
        select: { id: true },
      });
      if (parent) verifiedParentOrderId = parent.id;
    }

    const isParcel = Boolean(packIt);
    const verified = await calculateVerifiedCart(
      prisma,
      dbVendorId,
      items,
      promoCode,
      isParcel,
      verifiedParentOrderId,
      validCheckinSource,
      req.body.skipAutoPromo !== true
    );

    if (verified.finalTotal <= 0) {
      return res.status(400).json({ error: 'Order total must be greater than ₹0 for Razorpay' });
    }

    const rzpOrder = await ctx.client.orders.create({
      amount: Math.round(verified.finalTotal * 100),
      currency: 'INR',
      receipt: `rcpt_${dbVendorId.slice(0, 8)}_${Date.now()}`,
      partial_payment: false,
    });

    const draftOrder = await prisma.order.create({
      data: {
        vendorId: dbVendorId,
        token: 0, // Assigned atomically only after payment is captured
        customerName: String(customerName || 'Online Order').slice(0, 120),
        customerPhone: String(customerPhone || '0000000000').slice(0, 20),
        customerNote: cleanNote,
        paymentMode: 'RAZORPAY',
        paymentStatus: 'PENDING',
        status: 'awaiting_payment',
        kitchenStatus: 'awaiting_payment',
        tableId: String(tableId || 'Counter').slice(0, 40),
        total: verified.finalTotal,
        razorpayOrderId: rzpOrder.id,
        paymentExpiresAt: new Date(Date.now() + 15 * 60 * 1000),
        promoCode: verified.appliedPromo?.code ?? null,
        discountAmount: verified.discountAmount + verified.checkinOfferDiscount,
        packingFee: verified.packingFee,
        ...(validPushSub ? { pushSubscription: validPushSub } : {}),
        ...(verifiedParentOrderId ? { checkinParentOrderId: verifiedParentOrderId } : {}),
        ...(verifiedParentOrderId && validCheckinSource
          ? { checkinSource: validCheckinSource }
          : {}),
        items: {
          create: verified.verifiedItems.map((item) => ({
            menuItemId: item.menuItemId,
            name: item.name,
            qty: item.qty,
            price: item.price,
          })),
        },
      },
    });

    return res.status(201).json({
      orderId: draftOrder.id,
      razorpayOrderId: rzpOrder.id,
      amount: rzpOrder.amount,
      currency: rzpOrder.currency || 'INR',
      keyId: ctx.keyId,
      verifiedTotal: verified.finalTotal,
    });
  } catch (error: any) {
    if (error?.statusCode === 400) return res.status(400).json({ error: error.message });
    console.error('Razorpay init error:', error?.message || error);
    return res.status(500).json({ error: 'Failed to initialize Razorpay payment' });
  }
});

// Public: Phase B1 — Fast-path verification after Razorpay browser callback
app.post('/api/orders/:orderId/verify-razorpay', async (req, res) => {
  try {
    const orderId = paramStr(req.params.orderId);
    const { razorpayOrderId, razorpayPaymentId, razorpaySignature } = req.body;
    if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
      return res.status(400).json({ error: 'Missing Razorpay verification fields' });
    }

    const order = await prisma.order.findUnique({
      where: { id: orderId },
      select: {
        id: true,
        vendorId: true,
        razorpayOrderId: true,
        paymentStatus: true,
        token: true,
        total: true,
        billNo: true,
      },
    });
    if (!order) return res.status(404).json({ error: 'Order not found' });
    if (order.paymentStatus === 'PAID') {
      return res.json({
        id: order.id,
        tokenNumber: String(order.token),
        billNo: order.billNo,
        total: order.total,
        paymentStatus: 'PAID',
      });
    }
    if (order.razorpayOrderId !== String(razorpayOrderId)) {
      return res.status(400).json({ error: 'Razorpay order mismatch' });
    }

    const ctx = await getVendorRazorpayContext(prisma, order.vendorId);
    if (!ctx) return res.status(400).json({ error: 'Vendor Razorpay credentials not configured' });

    const expectedSig = crypto
      .createHmac('sha256', ctx.keySecret)
      .update(`${razorpayOrderId}|${razorpayPaymentId}`)
      .digest('hex');

    const sigBuf = Buffer.from(String(razorpaySignature), 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return res.status(400).json({ error: 'Invalid Razorpay payment signature' });
    }

    const payment: any = await ctx.client.payments.fetch(String(razorpayPaymentId));
    const { order: confirmed } = await razorpayReconciler.confirmRazorpayPayment(order.id, payment);

    return res.json({
      id: confirmed.id,
      tokenNumber: String(confirmed.token),
      billNo: confirmed.billNo,
      total: confirmed.total,
      paymentStatus: confirmed.paymentStatus,
    });
  } catch (error: any) {
    if (error?.statusCode) return res.status(error.statusCode).json({ error: error.message });
    console.error('Razorpay verify error:', error?.message || error);
    return res.status(500).json({ error: 'Failed to verify Razorpay payment' });
  }
});

// Public: Payment Config for Customer Checkout
app.get('/api/vendors/:vendorId/payment/public', async (req, res) => {
  try {
    const dbVendorId = await getDbVendorId(req.params.vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const paymentConfig = await prisma.paymentData.findUnique({
      where: { vendorId: dbVendorId },
    });

    if (!paymentConfig || !paymentConfig.isActive) {
      return res.json({ available: false });
    }

    return res.json({
      available: true,
      paymentType: paymentConfig.paymentType,
      upiId: safeDecrypt(paymentConfig.upiId),
      qrImagePath: paymentConfig.qrImagePath,
      razorpayKeyId: paymentConfig.razorpayKeyId,
    });
  } catch {
    return res.status(500).json({ error: 'Failed to retrieve public payment data' });
  }
});

// --- MENU ROUTES ---

// Public: Customer Menu
app.get('/api/vendors/:vendorId/menu', async (req, res) => {
  try {
    const dbVendorId = await getDbVendorId(req.params.vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const items = await prisma.menuItem.findMany({
      where: { vendorId: dbVendorId },
      orderBy: [{ available: 'desc' }, { name: 'asc' }],
    });
    return res.json({ items });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch menu' });
  }
});

// Owner-Scoped: Menu Editor CRUD
app.get('/api/vendors/:vendorId/menu-editor', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const items = await prisma.menuItem.findMany({
      where: { vendorId: req.vendorId! },
      include: {
        recipes: {
          select: { inventoryItemId: true, quantityUsed: true },
        },
      },
      orderBy: { category: 'asc' },
    });
    return res.json({ items });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch editor menu' });
  }
});

app.post('/api/vendors/:vendorId/menu', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || '').trim();
    const prep = String(req.body.prep || '10 min').trim();
    const price = Number(req.body.price);
    const hasCostPrice =
      req.body.costPrice !== undefined && req.body.costPrice !== null && req.body.costPrice !== '';
    const costPrice = hasCostPrice ? Number(req.body.costPrice) : null;

    if (!name || name.length > 120) {
      return res.status(400).json({ error: 'Menu item name is required (max 120 chars)' });
    }
    if (!category || category.length > 60) {
      return res.status(400).json({ error: 'Category is required' });
    }
    if (!Number.isFinite(price) || price <= 0) {
      return res.status(400).json({ error: 'Price must be a positive finite number' });
    }
    if (costPrice !== null && (!Number.isFinite(costPrice) || costPrice < 0)) {
      return res.status(400).json({ error: 'Cost price must be a non-negative finite number' });
    }

    const newItem = await prisma.menuItem.create({
      data: {
        name,
        category,
        price,
        prep,
        veg: Boolean(req.body.veg),
        available: req.body.available ?? true,
        imageUrl: req.body.imageUrl || null,
        description: req.body.description || null,
        costPrice,
        emoji: req.body.emoji || null,
        remarks: req.body.remarks || null,
        badgeLabel: req.body.badgeLabel || null,
        vendorId: req.vendorId!,
      },
    });
    return res.status(201).json(newItem);
  } catch {
    return res.status(500).json({ error: 'Failed to save menu item' });
  }
});

app.patch('/api/vendors/:vendorId/menu/:itemId', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const itemId = paramStr(req.params.itemId);
    const {
      name, category, price, prep, veg, available,
      imageUrl, description, costPrice, emoji, remarks, badgeLabel,
    } = req.body;

    const updateData: Record<string, any> = {};
    if (name !== undefined) {
      const cleanName = String(name).trim();
      if (!cleanName || cleanName.length > 120) {
        return res.status(400).json({ error: 'Menu item name is required (max 120 chars)' });
      }
      updateData.name = cleanName;
    }
    if (category !== undefined) {
      const cleanCategory = String(category).trim();
      if (!cleanCategory || cleanCategory.length > 60) {
        return res.status(400).json({ error: 'Category is required' });
      }
      updateData.category = cleanCategory;
    }
    if (price !== undefined) {
      const numPrice = Number(price);
      if (!Number.isFinite(numPrice) || numPrice <= 0) {
        return res.status(400).json({ error: 'Price must be a positive finite number' });
      }
      updateData.price = numPrice;
    }
    if (prep !== undefined) updateData.prep = String(prep).trim();
    if (veg !== undefined) updateData.veg = Boolean(veg);
    if (available !== undefined) updateData.available = Boolean(available);
    if (imageUrl !== undefined) updateData.imageUrl = imageUrl || null;
    if (description !== undefined) updateData.description = description || null;
    if (costPrice !== undefined) {
      if (costPrice === null || costPrice === '') {
        updateData.costPrice = null;
      } else {
        const numCost = Number(costPrice);
        if (!Number.isFinite(numCost) || numCost < 0) {
          return res.status(400).json({ error: 'Cost price must be a non-negative finite number' });
        }
        updateData.costPrice = numCost;
      }
    }
    if (emoji !== undefined) updateData.emoji = emoji || null;
    if (remarks !== undefined) updateData.remarks = remarks || null;
    if (badgeLabel !== undefined) updateData.badgeLabel = badgeLabel || null;

    const result = await prisma.menuItem.updateMany({
      where: { id: itemId, vendorId: req.vendorId! },
      data: updateData,
    });
    if (result.count !== 1) return res.status(404).json({ error: 'Menu item not found' });

    const updatedItem = await prisma.menuItem.findFirst({
      where: { id: itemId, vendorId: req.vendorId! },
    });
    return res.json(updatedItem);
  } catch {
    return res.status(500).json({ error: 'Failed to update item' });
  }
});

app.delete('/api/vendors/:vendorId/menu/:itemId', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const result = await prisma.menuItem.deleteMany({
      where: { id: paramStr(req.params.itemId), vendorId: req.vendorId! },
    });
    if (result.count !== 1) return res.status(404).json({ error: 'Menu item not found' });
    return res.json({ success: true });
  } catch {
    return res.status(500).json({ error: 'Failed to delete item' });
  }
});

// --- OFFERS & PROMOS ROUTES ---

// Public: Active Promos (BE-8 filters out exhausted promos)
app.get('/api/vendors/:vendorId/promos', async (req, res) => {
  try {
    const dbVendorId = await getDbVendorId(req.params.vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const now = new Date();
    const promos = await prisma.promo.findMany({
      where: {
        vendorId: dbVendorId,
        isActive: true,
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      },
      orderBy: { createdAt: 'desc' },
    });
    const availablePromos = promos.filter(
      (p) => p.maxUses === null || p.currentUses < p.maxUses
    );
    return res.json({ promos: availablePromos });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch promos' });
  }
});

// Owner-Scoped: Create Promo (BE-8 guard-rails: unique code, flat < minOrder, valid maxUses & future expiry)
app.post('/api/vendors/:vendorId/promos', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const { code, type, value, minOrderValue, maxUses, expiresAt, applyTo } = req.body;
    const cleanCode = String(code || '').trim().toUpperCase();
    if (!cleanCode) return res.status(400).json({ error: 'Promo code is required' });

    const numValue = Number(value);
    const numMinOrder = Number(minOrderValue || 0);
    const isPct = type === 'PERCENTAGE' || type === 'Percentage discount (%)';
    const isFlat = type === 'FLAT';

    if (!Number.isFinite(numValue) || numValue <= 0) {
      return res.status(400).json({ error: 'Discount value must be greater than 0' });
    }
    if (isPct && (numValue < 1 || numValue > 90)) {
      return res.status(400).json({ error: 'Percentage discount must be between 1 and 90' });
    }
    if (!Number.isFinite(numMinOrder) || numMinOrder < 0) {
      return res.status(400).json({ error: 'Minimum order value must be 0 or more' });
    }
    if (isFlat && numMinOrder <= numValue) {
      return res.status(400).json({
        error: 'Flat discount must be strictly less than minimum order value',
      });
    }

    const parsedMaxUses =
      maxUses !== undefined && maxUses !== null && maxUses !== '' ? Number(maxUses) : null;
    if (parsedMaxUses !== null && (!Number.isInteger(parsedMaxUses) || parsedMaxUses <= 0)) {
      return res.status(400).json({ error: 'Max uses must be a positive whole number' });
    }

    let parsedExpiry: Date | null = null;
    if (expiresAt) {
      const rawExp = String(expiresAt).trim();
      parsedExpiry = /^\d{4}-\d{2}-\d{2}$/.test(rawExp)
        ? new Date(`${rawExp}T23:59:59.999+05:30`)
        : new Date(rawExp);
      if (Number.isNaN(parsedExpiry.getTime())) {
        return res.status(400).json({ error: 'Invalid expiry date' });
      }
      if (getIstDateKey(parsedExpiry) < getIstDateKey(new Date())) {
        return res.status(400).json({ error: 'Expiry date cannot be in the past' });
      }
    }

    const savedPromo = await prisma.promo.create({
      data: {
        vendorId: req.vendorId!,
        code: cleanCode,
        type,
        value: numValue,
        minOrderValue: numMinOrder,
        maxUses: parsedMaxUses,
        expiresAt: parsedExpiry,
        isActive: true,
        applyTo: applyTo || 'ALL',
      },
    });
    return res.status(201).json(savedPromo);
  } catch (error: any) {
    if (error?.code === 'P2002') {
      return res.status(409).json({
        error: `Promo code ${String(req.body?.code || '').trim().toUpperCase()} already exists`,
      });
    }
    return res.status(500).json({ error: error.message || 'Failed to save promo' });
  }
});

// Owner-Scoped: Delete Promo
app.delete('/api/vendors/:vendorId/promos/:promoId', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const result = await prisma.promo.deleteMany({
      where: { id: paramStr(req.params.promoId), vendorId: req.vendorId! },
    });
    if (result.count !== 1) return res.status(404).json({ error: 'Promo not found' });
    return res.json({ success: true });
  } catch {
    return res.status(500).json({ error: 'Failed to delete promo' });
  }
});

// Public: Verify Promo at Checkout (Server DB prices only)
app.post('/api/vendors/:vendorId/promos/verify', async (req, res) => {
  try {
    const dbVendorId = await getDbVendorId(req.params.vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const { code, cartItems } = req.body;
    const { discountAmount, finalTotal, appliedPromo } = await calculateVerifiedCart(
      prisma,
      dbVendorId,
      cartItems,
      code,
      false
    );

    return res.json({
      success: true,
      promoId: appliedPromo?.id || null,
      discountAmount,
      newTotal: finalTotal,
    });
  } catch (error: any) {
    if (error.statusCode === 400) return res.status(400).json({ error: error.message });
    return res.status(500).json({ error: 'Failed to verify promo.' });
  }
});

// --- ANALYTICS & SALES ROUTES (Owner-Scoped) ---

app.get('/api/vendors/:vendorId/analytics', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const today = new Date();
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(today.getDate() - 30);

    const orders = await prisma.order.findMany({
      where: {
        vendorId: req.vendorId!,
        createdAt: { gte: thirtyDaysAgo },
        kitchenStatus: 'completed',
      },
      include: { items: true },
    });

    const totalOrders = orders.length;
    let totalRevenue = 0;
    let upi = 0, cash = 0, card = 0;

    orders.forEach((o) => {
      totalRevenue += o.total;
      if (o.paymentMode === 'UPI' || o.paymentMode === 'RAZORPAY') upi++;
      else if (o.paymentMode === 'CASH') cash++;
      else card++;
    });

    const avgOrder = totalOrders > 0 ? Math.round(totalRevenue / totalOrders) : 0;
    const calcPercent = (val: number) => (totalOrders > 0 ? Math.round((val / totalOrders) * 100) : 0);

    const itemTracker: Record<string, any> = {};
    orders.forEach((order) => {
      (order.items || []).forEach((item) => {
        if (!itemTracker[item.name]) {
          itemTracker[item.name] = { id: item.id, name: item.name, rev: 0, sold: 0 };
        }
        itemTracker[item.name].rev += item.price * item.qty;
        itemTracker[item.name].sold += item.qty;
      });
    });

    const topItems = Object.values(itemTracker)
      .sort((a: any, b: any) => b.rev - a.rev)
      .slice(0, 5)
      .map((item: any) => ({ ...item, rev: item.rev.toLocaleString('en-IN') }));

    const dailyRevenue = new Array(30).fill(0);
    orders.forEach((order) => {
      const diffTime = Math.abs(today.getTime() - new Date(order.createdAt).getTime());
      const daysAgo = Math.floor(diffTime / (1000 * 60 * 60 * 24));
      if (daysAgo < 30) dailyRevenue[29 - daysAgo] += order.total;
    });

    const maxDaily = Math.max(...dailyRevenue, 1);
    const trend = dailyRevenue.map((rev) => Math.round((rev / maxDaily) * 100));

    const hourBuckets = { morning: 0, lunch: 0, evening: 0, night: 0 };
    orders.forEach((order) => {
      const hour = new Date(order.createdAt).getHours();
      if (hour >= 9 && hour < 12) hourBuckets.morning++;
      else if (hour >= 12 && hour < 15) hourBuckets.lunch++;
      else if (hour >= 17 && hour < 20) hourBuckets.evening++;
      else if (hour >= 20 && hour < 23) hourBuckets.night++;
    });

    const maxHour = Math.max(hourBuckets.morning, hourBuckets.lunch, hourBuckets.evening, hourBuckets.night, 1);
    const peakPercent = (val: number) => Math.round((val / maxHour) * 100);

    const peakHours = [
      { label: '6–8 PM', percentage: peakPercent(hourBuckets.evening) },
      { label: '8–10 PM', percentage: peakPercent(hourBuckets.night) },
      { label: '12–2 PM', percentage: peakPercent(hourBuckets.lunch) },
      { label: '9–11 AM', percentage: peakPercent(hourBuckets.morning) },
    ];

    return res.json({
      revenue: totalRevenue.toLocaleString('en-IN'),
      orders: totalOrders,
      avgOrder,
      rating: 4.8,
      paymentSplit: [
        { label: 'UPI / QR', percentage: calcPercent(upi), color: 'bg-blue-500' },
        { label: 'Cash', percentage: calcPercent(cash), color: 'bg-[#E5B35C]' },
        { label: 'Card', percentage: calcPercent(card), color: 'bg-gray-500' },
      ],
      peakHours,
      topItems,
      trend,
    });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch analytics' });
  }
});

app.get('/api/vendors/:vendorId/sales', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const requestedDays = Number(req.query.days);
    const days =
      Number.isFinite(requestedDays) && requestedDays > 0
        ? Math.min(Math.floor(requestedDays), 365)
        : 30;

    const since = new Date(Date.now() - (days + 1) * 86400000);

    const orders = await prisma.order.findMany({
      where: {
        vendorId: req.vendorId!,
        kitchenStatus: { in: ['completed', 'cancelled', 'rejected'] },
        createdAt: { gte: since },
      },
      select: {
        id: true,
        token: true,
        total: true,
        paymentMode: true,
        paymentStatus: true,
        kitchenStatus: true,
        customerName: true,
        customerPhone: true,
        customerNote: true,
        cancelReason: true,
        tableId: true,
        promoCode: true,
        discountAmount: true,
        packingFee: true,
        createdAt: true,
        billNo: true,
        localToken: true,
        offline: true,
        items: {
          select: { name: true, qty: true, price: true },
        },
      },
      orderBy: { createdAt: 'desc' },
    });

    return res.json({ orders });
  } catch (error: any) {
    console.error('Sales fetch error:', error?.code || '', error?.message || error);
    return res.status(500).json({ error: 'Failed to fetch sales data' });
  }
});

// --- ORDER & CHECKOUT ENGINE ---

// Public: Create Order (Server DB Pricing + Razorpay HMAC/API/Replay Verification + Atomic Auto-86)
app.post('/api/orders', async (req, res) => {
  try {
    const {
      vendorId,
      tableId,
      customerName,
      customerPhone,
      customerNote,
      items,
      paymentMode,
      promoCode,
      packIt,
      razorpayOrderId,
      razorpayPaymentId,
      razorpaySignature,
      pushSubscription,
      checkinParentOrderId,
      checkinSource,
    } = req.body;

    const validPushSub = sanitizePushSubscription(pushSubscription);
    const cleanNote =
      typeof customerNote === 'string' && customerNote.trim()
        ? customerNote.trim().slice(0, 200)
        : null;
    const dbVendorId = await getDbVendorId(vendorId);
    if (!dbVendorId) return res.status(404).json({ error: 'Vendor not found' });

    const validCheckinSource =
      checkinSource === 'rem' || checkinSource === 'off' ? checkinSource : null;
    let verifiedParentOrderId: string | null = null;
    if (typeof checkinParentOrderId === 'string' && checkinParentOrderId.trim()) {
      const parent = await prisma.order.findFirst({
        where: { id: checkinParentOrderId.trim(), vendorId: dbVendorId },
        select: { id: true },
      });
      if (parent) verifiedParentOrderId = parent.id;
    }

    const normalizedMode = String(paymentMode || 'CASH').trim().toUpperCase();
    const allowedModes = ['CASH', 'UPI', 'RAZORPAY', 'ONLINE', 'CARD'];
    if (!allowedModes.includes(normalizedMode)) {
      return res.status(400).json({ error: 'Unsupported payment mode' });
    }

    const isParcel = Boolean(packIt);
    const preCheck = await calculateVerifiedCart(
      prisma,
      dbVendorId,
      items,
      promoCode,
      isParcel,
      verifiedParentOrderId,
      validCheckinSource,
      req.body.skipAutoPromo !== true
    );
    const paymentConfig = await prisma.paymentData.findUnique({
      where: { vendorId: dbVendorId },
    });

    const requiresRazorpayProof =
      normalizedMode === 'RAZORPAY' ||
      normalizedMode === 'ONLINE' ||
      Boolean(razorpayPaymentId) ||
      (normalizedMode !== 'CASH' &&
        paymentConfig?.isActive &&
        paymentConfig.paymentType?.toUpperCase() === 'RAZORPAY');

    let verifiedRzpOrderId: string | null = null;
    let verifiedRzpPaymentId: string | null = null;

    if (requiresRazorpayProof) {
      if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
        return res.status(400).json({ error: 'Missing Razorpay payment verification proof' });
      }
      if (!paymentConfig?.razorpayKeyId || !paymentConfig?.razorpayKeySecret) {
        return res.status(400).json({ error: 'Vendor Razorpay credentials are not configured' });
      }

      const secret = decrypt(paymentConfig.razorpayKeySecret);
      const expectedSig = crypto
        .createHmac('sha256', secret)
        .update(`${razorpayOrderId}|${razorpayPaymentId}`)
        .digest('hex');

      const sigBuf = Buffer.from(String(razorpaySignature), 'utf8');
      const expBuf = Buffer.from(expectedSig, 'utf8');
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return res.status(400).json({ error: 'Invalid Razorpay payment signature' });
      }

      const razorpay = new Razorpay({
        key_id: paymentConfig.razorpayKeyId,
        key_secret: secret,
      });
      const payment: any = await razorpay.payments.fetch(String(razorpayPaymentId));
      const expectedPaise = Math.round(preCheck.finalTotal * 100);

      if (
        payment.order_id !== String(razorpayOrderId) ||
        Number(payment.amount) !== expectedPaise ||
        String(payment.currency || '').toUpperCase() !== 'INR' ||
        String(payment.status) !== 'captured'
      ) {
        return res.status(400).json({ error: 'Razorpay payment is not captured or does not match order total' });
      }

      verifiedRzpOrderId = String(razorpayOrderId);
      verifiedRzpPaymentId = String(razorpayPaymentId);
    }

    const newOrder = await prisma.$transaction(async (tx) => {
      const {
        verifiedItems,
        finalTotal,
        appliedPromo,
        discountAmount,
        checkinOfferDiscount,
        packingFee,
      } = await calculateVerifiedCart(
        tx,
        dbVendorId,
        items,
        promoCode,
        isParcel,
        verifiedParentOrderId,
        validCheckinSource,
        req.body.skipAutoPromo !== true
      );

      if (verifiedRzpPaymentId && finalTotal !== preCheck.finalTotal) {
        throw Object.assign(new Error('Menu prices changed during checkout. Please retry.'), {
          statusCode: 409,
        });
      }

      if (appliedPromo) {
        const promoUpdate = await tx.promo.updateMany({
          where: {
            id: appliedPromo.id,
            vendorId: dbVendorId,
            isActive: true,
            ...(appliedPromo.maxUses !== null
              ? { currentUses: { lt: appliedPromo.maxUses } }
              : {}),
          },
          data: { currentUses: { increment: 1 } },
        });
        if (promoUpdate.count !== 1) {
          throw Object.assign(new Error('Promo code usage limit was just reached.'), { statusCode: 400 });
        }
      }

      await deductInventoryAndAuto86(tx, dbVendorId, verifiedItems);
      const nextToken = await allocateDailyToken(tx, dbVendorId);
      const nextBillNo = await allocateFyBillNo(tx, dbVendorId);

      const createdOrder = await tx.order.create({
        data: {
          vendorId: dbVendorId,
          token: nextToken,
          customerName: String(customerName || 'Counter Order').slice(0, 120),
          customerPhone: String(customerPhone || '0000000000').slice(0, 20),
          customerNote: cleanNote,
          paymentMode: normalizedMode,
          paymentStatus: verifiedRzpPaymentId ? 'PAID' : 'PENDING',
          tableId: String(tableId || 'Counter').slice(0, 40),
          total: finalTotal,
          kitchenStatus: 'pending',
          razorpayOrderId: verifiedRzpOrderId,
          razorpayPaymentId: verifiedRzpPaymentId,
          promoCode: appliedPromo?.code ?? null,
          discountAmount: discountAmount + checkinOfferDiscount,
          billNo: nextBillNo,
          packingFee,
          ...(validPushSub ? { pushSubscription: validPushSub } : {}),
          ...(verifiedParentOrderId ? { checkinParentOrderId: verifiedParentOrderId } : {}),
          ...(verifiedParentOrderId && validCheckinSource ? { checkinSource: validCheckinSource } : {}),
          items: {
            create: verifiedItems.map((item) => ({
              menuItemId: item.menuItemId,
              name: item.name,
              qty: item.qty,
              price: item.price,
            })),
          },
        },
      });

      return createdOrder;
    });

    return res.status(201).json({
      id: newOrder.id,
      tokenNumber: newOrder.token.toString(),
      total: newOrder.total,
      paymentStatus: newOrder.paymentStatus,
      billNo: newOrder.billNo,
      promoCode: newOrder.promoCode,
      discountAmount: newOrder.discountAmount,
    });
  } catch (error: any) {
    if (error?.code === 'P2002') {
      return res.status(409).json({ error: 'This payment has already been used for an order.' });
    }
    if (error.statusCode) {
      return res.status(error.statusCode).json({ error: error.message });
    }
    return res.status(500).json({ error: 'Failed to create order' });
  }
});

// Owner-Scoped: Staff Counter POS Order (BE-14 idempotent + offline sync + BE-12 FY billNo)
app.post('/api/vendors/:vendorId/counter-orders', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const dbVendorId = req.vendorId!;
    const {
      tableId,
      customerName,
      customerPhone,
      customerNote,
      items,
      paymentMode,
      packIt,
      manualDiscount,
      clientOrderId: bodyClientOrderId,
      clientTotal,
      offline,
      occurredAt,
      localToken,
      localBillNo,
      paymentStatus: bodyPaymentStatus,
      staffId,
      deviceId,
      meta,
    } = req.body;

    const cleanNote =
      typeof customerNote === 'string' && customerNote.trim()
        ? customerNote.trim().slice(0, 200)
        : null;
    const rawClientOrderId = String(bodyClientOrderId || req.header('idempotency-key') || '').trim();
    const clientOrderId = rawClientOrderId ? rawClientOrderId.slice(0, 80) : null;
    const isOfflineSync = Boolean(offline);

    const normalizedMode = String(paymentMode || 'CASH').trim().toUpperCase();
    if (!['CASH', 'UPI', 'CARD'].includes(normalizedMode)) {
      return res.status(400).json({ error: 'Unsupported counter payment mode' });
    }

    const cleanLocalBillNo =
      typeof localBillNo === 'string' && localBillNo.trim() ? localBillNo.trim().slice(0, 24) : null;
    const cleanLocalToken =
      typeof localToken === 'string' && localToken.trim() ? localToken.trim().slice(0, 24) : null;

    // 1. Idempotency fast-path: repeat clientOrderId returns original order (never duplicates)
    if (clientOrderId) {
      const existing = await prisma.order.findFirst({
        where: { vendorId: dbVendorId, clientOrderId },
      });
      if (existing) {
        if (isOfflineSync && !existing.offline) {
          const patched = await prisma.order.update({
            where: { id: existing.id },
            data: {
              offline: true,
              ...(cleanLocalBillNo ? { billNo: cleanLocalBillNo } : {}),
              ...(cleanLocalToken ? { localToken: cleanLocalToken } : {}),
              kitchenStatus: 'completed',
              status: 'completed',
              servedAt: existing.servedAt || new Date(),
            },
          });
          return res.status(200).json({
            id: patched.id,
            tokenNumber: patched.localToken || String(patched.token),
            billNo: patched.billNo,
            total: patched.total,
            duplicate: true,
          });
        }
        return res.status(200).json({
          id: existing.id,
          tokenNumber: existing.localToken || String(existing.token),
          billNo: existing.billNo,
          total: existing.total,
          duplicate: true,
        });
      }
    }

    const isParcel = Boolean(packIt);
    const rawDiscount = Math.max(0, Math.floor(Number(manualDiscount) || 0));
    const parsedOccurredAt =
      isOfflineSync && occurredAt && !Number.isNaN(new Date(occurredAt).getTime())
        ? new Date(occurredAt)
        : null;
    const cleanPaymentStatus =
      ['PAID', 'UNPAID', 'PENDING'].includes(String(bodyPaymentStatus || '').toUpperCase())
        ? String(bodyPaymentStatus).toUpperCase()
        : 'PAID';
    const cleanStaffId =
      typeof staffId === 'string' && staffId.trim()
        ? staffId.trim().slice(0, 64)
        : req.header('x-staff-id') || null;
    const cleanDeviceId =
      typeof deviceId === 'string' && deviceId.trim()
        ? deviceId.trim().slice(0, 64)
        : req.header('x-device-id') || null;

    const newOrder = await prisma.$transaction(async (tx) => {
      let orderItemsToCreate: Array<{ menuItemId?: string | null; name: string; qty: number; price: number }> = [];
      let deductibleItems: VerifiedCartItem[] = [];
      let safeDiscount = 0;
      let packingFee = isParcel ? PACKING_FEE_INR : 0;
      let finalTotal = 0;

      if (isOfflineSync) {
        // Offline sync: keep the device prices & total printed on the customer's slip
        if (!Array.isArray(items) || items.length === 0) {
          throw Object.assign(new Error('Cart cannot be empty'), { statusCode: 400 });
        }
        const ids = items
          .map((i: any) => (i?.menuItemId || i?.id ? String(i.menuItemId || i.id) : null))
          .filter((x): x is string => Boolean(x));
        const dbMenu = ids.length
          ? await tx.menuItem.findMany({
              where: { vendorId: dbVendorId, id: { in: ids } },
              include: { recipes: { include: { inventoryItem: true } } },
            })
          : [];

        let subtotal = 0;
        for (const raw of items) {
          const qty = Math.floor(Number(raw?.qty));
          if (!Number.isFinite(qty) || qty <= 0 || qty > 99) {
            throw Object.assign(new Error('Invalid item quantity'), { statusCode: 400 });
          }
          const reqId = raw?.menuItemId || raw?.id ? String(raw.menuItemId || raw.id) : null;
          const match = reqId ? dbMenu.find((m) => m.id === reqId) : undefined;
          const unitPrice =
            Number.isFinite(Number(raw?.price)) && Number(raw.price) >= 0
              ? Number(raw.price)
              : match
              ? Number(match.price)
              : 0;
          const itemName = String(raw?.name || match?.name || 'Item').slice(0, 120);
          subtotal += unitPrice * qty;
          orderItemsToCreate.push({
            menuItemId: match?.id || reqId || null,
            name: itemName,
            qty,
            price: unitPrice,
          });
          if (match && match.recipes.length > 0) {
            deductibleItems.push({
              menuItemId: match.id,
              name: match.name,
              category: match.category,
              price: unitPrice,
              qty,
              recipes: match.recipes.map((r) => ({
                inventoryItemId: r.inventoryItemId,
                quantityUsed: Number(r.quantityUsed),
                inventoryItem: {
                  id: r.inventoryItem.id,
                  name: r.inventoryItem.name,
                  unit: r.inventoryItem.unit,
                  currentStock: Number(r.inventoryItem.currentStock),
                },
              })),
            });
          }
        }
        safeDiscount = Math.min(rawDiscount, subtotal);
        const computed = Math.max(0, Math.round(subtotal - safeDiscount + packingFee));
        finalTotal =
          typeof clientTotal === 'number' && Number.isFinite(clientTotal) && clientTotal >= 0
            ? Math.round(clientTotal)
            : computed;
      } else {
        const verified = await calculateVerifiedCart(tx, dbVendorId, items, undefined, isParcel);
        deductibleItems = verified.verifiedItems;
        packingFee = verified.packingFee;
        safeDiscount = Math.min(rawDiscount, verified.subtotal);
        finalTotal = Math.max(0, Math.round(verified.subtotal - safeDiscount + packingFee));
        orderItemsToCreate = verified.verifiedItems.map((item) => ({
          menuItemId: item.menuItemId,
          name: item.name,
          qty: item.qty,
          price: item.price,
        }));
      }

      if (deductibleItems.length > 0) {
        await deductInventoryAndAuto86(tx, dbVendorId, deductibleItems);
      }

      const nextToken = await allocateDailyToken(tx, dbVendorId);
      const billNo =
        isOfflineSync && cleanLocalBillNo
          ? cleanLocalBillNo
          : await allocateFyBillNo(tx, dbVendorId);

      return tx.order.create({
        data: {
          vendorId: dbVendorId,
          token: nextToken,
          localToken: cleanLocalToken,
          billNo,
          clientOrderId,
          offline: isOfflineSync,
          receivedAt: isOfflineSync ? new Date() : null,
          ...(parsedOccurredAt ? { createdAt: parsedOccurredAt } : {}),
          staffId: cleanStaffId,
          deviceId: cleanDeviceId,
          paymentUnverified: Boolean(meta?.unverified),
          customerName: String(customerName || 'Counter Walk-up').slice(0, 120),
          customerPhone: String(customerPhone || '0000000000').slice(0, 20),
          customerNote: cleanNote,
          paymentMode: normalizedMode,
          tableId: String(tableId || (isParcel ? 'Parcel' : 'Counter')).slice(0, 40),
          total: finalTotal,
          discountAmount: safeDiscount,
          packingFee,
          // Offline bills were already served from printed KOT — never ring the kitchen late
          kitchenStatus: isOfflineSync ? 'completed' : 'pending',
          status: isOfflineSync ? 'completed' : 'received',
          servedAt: isOfflineSync ? new Date() : null,
          paymentStatus: cleanPaymentStatus,
          items: { create: orderItemsToCreate },
        },
      });
    });

    return res.status(201).json({
      id: newOrder.id,
      tokenNumber: newOrder.localToken || newOrder.token.toString(),
      billNo: newOrder.billNo,
      total: newOrder.total,
    });
  } catch (error: any) {
    // Handle concurrent duplicate clientOrderId race cleanly
    if (error?.code === 'P2002') {
      const fallbackKey = String(req.body?.clientOrderId || req.header('idempotency-key') || '').trim();
      if (fallbackKey) {
        const existing = await prisma.order.findFirst({
          where: { vendorId: req.vendorId!, clientOrderId: fallbackKey },
        });
        if (existing) {
          return res.status(200).json({
            id: existing.id,
            tokenNumber: existing.localToken || String(existing.token),
            billNo: existing.billNo,
            total: existing.total,
            duplicate: true,
          });
        }
      }
    }
    if (error?.statusCode) {
      return res.status(error.statusCode).json({ error: error.message });
    }
    return res.status(500).json({ error: 'Failed to create counter order' });
  }
});

// Owner-Scoped: Active Kitchen Queue + Live Out-of-Stock Alerts (Active Recipes Only)
app.get('/api/vendors/:vendorId/kitchen-queue', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const [orders, linkedInventory] = await Promise.all([
      prisma.order.findMany({
        where: {
          vendorId: req.vendorId!,
          kitchenStatus: { notIn: ['awaiting_payment', 'completed', 'cancelled', 'rejected', 'expired'] },
        },
        include: { items: true },
        orderBy: { createdAt: 'asc' },
      }),
      prisma.inventoryItem.findMany({
        where: {
          vendorId: req.vendorId!,
          recipeItems: {
            some: {
              quantityUsed: { gt: 0 },
              menuItem: { available: true },
            },
          },
        },
        select: {
          id: true,
          name: true,
          unit: true,
          currentStock: true,
          recipeItems: {
            where: {
              quantityUsed: { gt: 0 },
              menuItem: { available: true },
            },
            select: {
              quantityUsed: true,
              menuItem: { select: { name: true } },
            },
          },
        },
        orderBy: { name: 'asc' },
      }),
    ]);

    const outOfStockItems = linkedInventory
      .map((item) => {
        const stock = Math.max(0, Number(item.currentStock));
        const affectedDishes = item.recipeItems
          .filter((r) => stock <= 0 || stock < Number(r.quantityUsed))
          .map((r) => r.menuItem.name);

        if (affectedDishes.length === 0) return null;

        return {
          id: item.id,
          name: item.name,
          unit: item.unit,
          currentStock: stock,
          affectedDishes: [...new Set(affectedDishes)],
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);

    return res.json({ orders, outOfStockItems });
  } catch (error: any) {
    console.error('Kitchen queue error:', error?.code || '', error?.message || error);
    return res.status(500).json({ error: 'Failed to load kitchen queue' });
  }
});

// Owner-Scoped: Atomic Kitchen Status Update (BE-6 cancelReason + audit log, BE-13 push orderId)
app.patch('/api/orders/:orderId/kitchen-status', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  const orderId = paramStr(req.params.orderId);
  const status = String(req.body.status || '').toLowerCase();
  const validStatuses = ['pending', 'preparing', 'ready', 'completed', 'cancelled', 'rejected'];
  if (!validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid kitchen status' });
  }

  const cancelReason =
    typeof req.body.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim().slice(0, 160)
      : null;

  try {
    type PushJob = {
      subscription: PushSubscription;
      orderId: string;
      vendorId: string;
      token: number;
      storeName: string;
    };

    const { updatedOrder, pushJob } = await prisma.$transaction(async (tx) => {
      let pendingPush: PushJob | null = null;

      const existingOrder = await tx.order.findFirst({
        where: { id: orderId, vendorId: req.vendorId! },
        include: {
          items: true,
          vendor: { select: { name: true, storeName: true } },
        },
      });
      if (!existingOrder) throw Object.assign(new Error('Order not found'), { statusCode: 404 });

      const isCancelRequest = status === 'cancelled' || status === 'rejected';
      const shouldSendReadyPush =
        (status === 'ready' || status === 'completed') &&
        existingOrder.kitchenStatus !== 'ready' &&
        existingOrder.kitchenStatus !== 'completed' &&
        Boolean(existingOrder.pushSubscription);

      if (isCancelRequest) {
        const cancelGate = await tx.order.updateMany({
          where: {
            id: orderId,
            vendorId: req.vendorId!,
            kitchenStatus: { notIn: ['cancelled', 'rejected'] },
          },
          data: { kitchenStatus: status, status, cancelReason, pushSubscription: Prisma.DbNull },
        });

        if (cancelGate.count === 1) {
          await logVendorAction(tx, {
            vendorId: req.vendorId!,
            type: 'ORDER_CANCEL',
            actorId: req.auth?.userId ?? null,
            staffId: req.header('x-staff-id') || null,
            orderId: existingOrder.id,
            amount: existingOrder.total,
            text: cancelReason || 'Order cancelled',
            meta: {
              token: existingOrder.token,
              reason: cancelReason,
              stage:
                existingOrder.paymentStatus === 'PAID'
                  ? 'afterPaid'
                  : existingOrder.kitchenStatus === 'ready'
                  ? 'afterReady'
                  : 'pending',
            },
          });

          const affectedMenuItemIds = new Set<string>();

          for (const orderItem of existingOrder.items) {
            const menuItem = await tx.menuItem.findFirst({
              where: {
                vendorId: req.vendorId!,
                name: { equals: orderItem.name.trim(), mode: 'insensitive' },
              },
              include: { recipes: true },
            });

            if (menuItem && menuItem.recipes.length > 0) {
              affectedMenuItemIds.add(menuItem.id);
              for (const recipe of menuItem.recipes) {
                const restoreQty = Number(recipe.quantityUsed) * Number(orderItem.qty);
                await tx.inventoryItem.updateMany({
                  where: { id: recipe.inventoryItemId, vendorId: req.vendorId! },
                  data: { currentStock: { increment: restoreQty } },
                });
              }
            }
          }

          for (const menuItemId of affectedMenuItemIds) {
            const fullRecipe = await tx.recipeItem.findMany({
              where: { menuItemId },
              include: { inventoryItem: true },
            });
            if (fullRecipe.every((r) => r.inventoryItem.currentStock >= r.quantityUsed)) {
              await tx.menuItem.updateMany({
                where: { id: menuItemId, vendorId: req.vendorId! },
                data: { available: true },
              });
            }
          }
        }
      } else {
        const result = await tx.order.updateMany({
          where: { id: orderId, vendorId: req.vendorId! },
          data: {
            kitchenStatus: status,
            status,
            ...(status === 'completed' && !existingOrder.servedAt ? { servedAt: new Date() } : {}),
          },
        });
        if (result.count !== 1) throw Object.assign(new Error('Order not found'), { statusCode: 404 });

        if (shouldSendReadyPush && existingOrder.pushSubscription) {
          pendingPush = {
            subscription: existingOrder.pushSubscription as unknown as PushSubscription,
            orderId: existingOrder.id,
            vendorId: existingOrder.vendorId,
            token: existingOrder.token,
            storeName: existingOrder.vendor.name || existingOrder.vendor.storeName || 'the counter',
          };
        }
      }

      const finalOrder = await tx.order.findFirst({
        where: { id: orderId, vendorId: req.vendorId! },
        include: { items: true },
      });

      return {
        updatedOrder: finalOrder,
        pushJob: pendingPush as PushJob | null,
      };
    });

    if (pushJob && isWebPushConfigured && webpush) {
      const payload = JSON.stringify({
        title: `Order #${pushJob.token} is ready!`,
        body: `Please collect your order from ${pushJob.storeName}.`,
        tag: `order-ready-${pushJob.orderId}`,
        orderId: pushJob.orderId,
        token: pushJob.token,
        url: `/?vendor=${encodeURIComponent(pushJob.vendorId)}&track=${encodeURIComponent(pushJob.orderId)}`,
      });

      webpush.sendNotification(pushJob.subscription, payload, { TTL: 1800 }).catch((err) => {
        console.warn(`Web Push failed for order #${pushJob.token}:`, err?.statusCode || err?.message);
      });
    }

    return res.json(updatedOrder);
  } catch (error: any) {
    if (error.statusCode) return res.status(error.statusCode).json({ error: error.message });
    return res.status(500).json({ error: 'Failed to update status' });
  }
});

// BE-5: Update payment status (supports UNPAID undo + immutable audit log)
app.patch('/api/orders/:orderId/payment-status', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const orderId = paramStr(req.params.orderId);
    const paymentStatus = String(req.body.paymentStatus || '').trim().toUpperCase();
    const reason = typeof req.body.reason === 'string' ? req.body.reason.trim().slice(0, 120) : '';
    if (!['PENDING', 'UNPAID', 'PAID', 'FAILED'].includes(paymentStatus)) {
      return res.status(400).json({ error: 'Invalid payment status' });
    }

    const updated = await prisma.$transaction(async (tx) => {
      const existing = await tx.order.findFirst({
        where: { id: orderId, vendorId: req.vendorId! },
        select: { id: true, token: true, total: true, paymentStatus: true },
      });
      if (!existing) return null;

      await tx.order.update({
        where: { id: existing.id },
        data: { paymentStatus },
      });

      const isUndo = existing.paymentStatus === 'PAID' && (paymentStatus === 'UNPAID' || paymentStatus === 'PENDING');
      await logVendorAction(tx, {
        vendorId: req.vendorId!,
        type: isUndo ? 'UNDO_PAID' : 'PAYMENT_STATUS',
        actorId: req.auth?.userId ?? null,
        staffId: req.header('x-staff-id') || null,
        orderId: existing.id,
        amount: existing.total,
        text: reason || `Payment changed ${existing.paymentStatus} → ${paymentStatus}`,
        meta: { token: existing.token, from: existing.paymentStatus, to: paymentStatus, reason },
      });

      return existing;
    });

    if (!updated) return res.status(404).json({ error: 'Order not found' });
    return res.json({ success: true, id: orderId, paymentStatus });
  } catch {
    return res.status(500).json({ error: 'Failed to update payment status' });
  }
});

// Public: Single Order Status (Customer Live Tracker)
app.get('/api/orders/:orderId/status', async (req, res) => {
  try {
    const orderId = paramStr(req.params.orderId);
    await razorpayReconciler.reconcilePendingRazorpayOrder(orderId, false);
    const order = await prisma.order.findUnique({
      where: { id: orderId },
      include: {
        items: true,
        vendor: { select: { name: true, customerLinks: true, checkinConfig: true } },
      },
    });

    if (!order) {
      return res.status(404).json({ error: 'Order not found' });
    }

    const activeQueue = await prisma.order.findMany({
      where: {
        vendorId: order.vendorId,
        kitchenStatus: { in: ['pending', 'received', 'preparing'] },
      },
      orderBy: { createdAt: 'asc' },
      select: { id: true, token: true, kitchenStatus: true, createdAt: true },
    });

    const aheadOrders = activeQueue.filter(
      (o) => o.id !== order.id && o.createdAt <= order.createdAt
    );

    const preparingOrder = activeQueue.find((o) => o.kitchenStatus === 'preparing');
    const nowMakingToken = preparingOrder?.token ?? activeQueue[0]?.token ?? order.token;

    const queueTokens = [
      ...aheadOrders.slice(0, 2).map((o) => o.token),
      order.token,
    ];

    const aheadCount = aheadOrders.length;
    const etaMinutes =
      order.kitchenStatus === 'ready' || order.kitchenStatus === 'completed'
        ? 0
        : Math.max(3, (aheadCount + 1) * 3);

    let checkinPayload: {
      reminderMsg?: string;
      offerTitle?: string;
      offerBody?: string;
      offerItemId?: string | null;
      offerItemName?: string;
      offerPrice?: number;
      regularPrice?: number;
      offerAvailable?: boolean;
    } | null = null;

    if (order.reminderSentAt || order.offerSentAt) {
      const cfg = mergeCheckinConfig(order.vendor?.checkinConfig);
      let offerItem: { id: string; name: string; price: number; available: boolean } | null = null;
      if (order.offerSentAt && cfg.offerItemId) {
        offerItem = await prisma.menuItem.findFirst({
          where: { id: cfg.offerItemId, vendorId: order.vendorId },
          select: { id: true, name: true, price: true, available: true },
        });
      }
      checkinPayload = {
        ...(order.reminderSentAt ? { reminderMsg: cfg.reminderMsg } : {}),
        ...(order.offerSentAt && offerItem
          ? {
              offerTitle: `Offer for you · ₹${cfg.offerPrice}`,
              offerBody: OFFER_TEMPLATES[cfg.offerTemplateIdx]
                .replace('{i}', offerItem.name)
                .replace('{p}', String(cfg.offerPrice)),
              offerItemId: offerItem.id,
              offerItemName: offerItem.name,
              offerPrice: cfg.offerPrice,
              regularPrice: Number(offerItem.price),
              offerAvailable: offerItem.available !== false,
            }
          : {}),
      };
    }

    let pendingUpi: { upiId?: string; qrImagePath?: string } | null = null;
    if (order.paymentMode === 'UPI' && order.paymentStatus !== 'PAID') {
      const payCfg = await prisma.paymentData.findUnique({
        where: { vendorId: order.vendorId },
        select: { isActive: true, paymentType: true, upiId: true, qrImagePath: true },
      });
      if (payCfg?.isActive && payCfg.paymentType === 'UPI') {
        pendingUpi = {
          upiId: safeDecrypt(payCfg.upiId) || undefined,
          qrImagePath: payCfg.qrImagePath || undefined,
        };
      }
    }

    return res.json({
      id: order.id,
      token: order.token,
      status: order.kitchenStatus,
      kitchenStatus: order.kitchenStatus,
      paymentMode: order.paymentMode,
      paymentStatus: order.paymentStatus,
      pendingUpi,
      total: order.total,
      tableId: order.tableId,
      customerNote: order.customerNote,
      cancelReason: order.cancelReason,
      vendorName: order.vendor?.name || 'OrderUstaad',
      servedAt: order.servedAt,
      reminderSentAt: order.reminderSentAt,
      offerSentAt: order.offerSentAt,
      checkinPayload,
      customerLinks: order.vendor?.customerLinks || [],
      items: order.items.map((i) => ({
        name: i.name,
        qty: i.qty,
        price: i.price,
      })),
      nowMakingToken,
      queueTokens,
      aheadCount,
      etaMinutes,
      billNo: order.billNo,
    });
  } catch (err) {
    console.error('Order status fetch error:', err);
    return res.status(500).json({ error: 'Failed to load order status' });
  }
});

// Dev-only Mock OTP (Disabled automatically in production)
if (process.env.NODE_ENV !== 'production') {
  app.post('/api/otp/send', (req, res) => {
    const { phone } = req.body;
    if (!phone) return res.status(400).json({ error: 'Phone number is required' });
    let formattedPhone = String(phone).replace(/\D/g, '');
    if (formattedPhone.length === 10) formattedPhone = `91${formattedPhone}`;
    return res.json({ sent: true, phone: formattedPhone });
  });

  app.post('/api/otp/verify', (req, res) => {
    const { phone, otp } = req.body;
    if (!phone || !otp) return res.status(400).json({ error: 'Phone number and OTP are both required' });
    const formattedPhone = String(phone).replace(/\D/g, '');
    if (otp === '1234' || otp === '123456') {
      return res.json({ verified: true, phone: formattedPhone });
    }
    return res.status(400).json({ error: 'Invalid mock OTP code. Please use 1234.' });
  });
}

app.post('/api/orders/:orderId/push-subscription', async (req, res) => {
  try {
    const validPushSub = sanitizePushSubscription(req.body?.subscription);
    if (!validPushSub) {
      return res.status(400).json({ error: 'Invalid push subscription payload' });
    }

    const updated = await prisma.order.updateMany({
      where: {
        id: paramStr(req.params.orderId),
        kitchenStatus: { notIn: ['ready', 'completed', 'cancelled', 'rejected'] },
      },
      data: { pushSubscription: validPushSub },
    });

    if (updated.count !== 1) {
      return res.status(404).json({ error: 'Active order not found' });
    }
    return res.json({ success: true });
  } catch {
    return res.status(500).json({ error: 'Failed to save push subscription' });
  }
});

// --- BRANDING STUDIO ROUTES (Owner-Scoped) ---

app.get('/api/vendors/:vendorId/branding', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const vendor = await prisma.vendor.findUnique({
      where: { id: req.vendorId! },
      select: {
        name: true,
        themeMode: true,
        accentColor: true,
        fontFamily: true,
        buttonRoundness: true,
        logoUrl: true,
        bannerUrl: true,
        showOfferStrip: true,
        offerText: true,
      },
    });
    if (!vendor) return res.status(404).json({ error: 'Vendor profile not found' });

    return res.status(200).json({
      storeName: vendor.name || 'Your Store',
      branding: {
        themeMode: vendor.themeMode || 'dark',
        accentColor: vendor.accentColor || '#E5B35C',
        fontFamily: vendor.fontFamily || 'font-sans',
        buttonRoundness: vendor.buttonRoundness || 'rounded-xl',
        logoUrl: vendor.logoUrl,
        bannerUrl: vendor.bannerUrl,
        showOfferStrip: vendor.showOfferStrip,
        offerText: vendor.offerText,
      },
    });
  } catch {
    return res.status(500).json({ error: 'Internal server failure' });
  }
});

app.patch('/api/vendors/:vendorId/branding', requireAuth, requireVendorOwner, async (req: AuthedRequest, res) => {
  try {
    const {
      themeMode, accentColor, fontFamily, buttonRoundness,
      logoUrl, bannerUrl, showOfferStrip, offerText,
    } = req.body;
    if (accentColor !== undefined && !isValidHexColor(String(accentColor))) {
      return res.status(400).json({ error: 'Accent color must be a valid hex code (e.g. #E5B35C)' });
    }

    const updatedVendor = await prisma.vendor.update({
      where: { id: req.vendorId! },
      data: {
        themeMode,
        accentColor,
        fontFamily,
        buttonRoundness,
        showOfferStrip,
        offerText,
        ...(logoUrl && { logoUrl }),
        ...(bannerUrl && { bannerUrl }),
      },
      select: {
        themeMode: true,
        accentColor: true,
        fontFamily: true,
        buttonRoundness: true,
        showOfferStrip: true,
        offerText: true,
        logoUrl: true,
        bannerUrl: true,
      },
    });

    return res.status(200).json({ success: true, branding: updatedVendor });
  } catch {
    return res.status(500).json({ error: 'Failed to update branding settings' });
  }
});

// --- GLOBAL ERROR CATCHER ---
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('Server Error:', err.message || err);
  if (err.message === 'Unauthenticated' || String(err.message || '').includes('token')) {
    return res.status(401).json({ error: 'Unauthorized: Invalid or expired session token' });
  }
  return res.status(500).json({
    error: 'Internal Server Error',
    ...(process.env.NODE_ENV !== 'production' ? { details: err.message } : {}),
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Pabee Backend running on port ${PORT}`));