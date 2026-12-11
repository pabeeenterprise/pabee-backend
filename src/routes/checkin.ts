import { Router, type Request, type Response, type RequestHandler } from 'express';
import * as webpushModule from 'web-push';
import type { PushSubscription } from 'web-push';

const webpush =
  typeof webpushModule.setVapidDetails === 'function'
    ? webpushModule
    : (webpushModule as unknown as { default?: typeof webpushModule }).default;

export interface CheckinConfig {
  enabled: boolean;
  reminderMsg: string;
  offerTemplateIdx: 0 | 1 | 2;
  offerItemId: string | null;
  offerPrice: number;
  highlightAfterMin: 15 | 20 | 30;
  whoCanSend: 'all' | 'owner';
  closeHourIst: number;
}

export const OFFER_TEMPLATES = [
  'Something sweet? {i} at ₹{p}',
  'Chai time! {i} at ₹{p}',
  'Just for you: {i} at ₹{p}',
] as const;

export const DEFAULT_CHECKIN_CONFIG: CheckinConfig = {
  enabled: true,
  reminderMsg: 'Anything else we can get you?',
  offerTemplateIdx: 0,
  offerItemId: null,
  offerPrice: 99,
  highlightAfterMin: 20,
  whoCanSend: 'all',
  closeHourIst: 23,
};

let vapidReady = false;
const VAPID_PUBLIC_KEY = process.env.VAPID_PUBLIC_KEY?.trim();
const VAPID_PRIVATE_KEY = process.env.VAPID_PRIVATE_KEY?.trim();
const VAPID_SUBJECT = (process.env.VAPID_SUBJECT || 'mailto:support@orderustaad.com').trim();

if (VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY && typeof webpush?.setVapidDetails === 'function') {
  try {
    webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
    vapidReady = true;
  } catch (err: any) {
    console.error('[WebPush] Invalid VAPID config in checkin router:', err?.message || err);
  }
}

function paramStr(val: string | string[] | undefined): string {
  if (!val) return '';
  return Array.isArray(val) ? String(val[0] || '') : String(val);
}

export function mergeCheckinConfig(raw: unknown): CheckinConfig {
  const src = (raw && typeof raw === 'object' ? raw : {}) as Partial<CheckinConfig>;
  const tpl = src.offerTemplateIdx === 1 || src.offerTemplateIdx === 2 ? src.offerTemplateIdx : 0;
  const hot = src.highlightAfterMin === 15 || src.highlightAfterMin === 30 ? src.highlightAfterMin : 20;
  const closeHr = Number(src.closeHourIst);
  return {
    enabled: typeof src.enabled === 'boolean' ? src.enabled : DEFAULT_CHECKIN_CONFIG.enabled,
    reminderMsg:
      String(src.reminderMsg ?? DEFAULT_CHECKIN_CONFIG.reminderMsg).trim().slice(0, 80) ||
      DEFAULT_CHECKIN_CONFIG.reminderMsg,
    offerTemplateIdx: tpl,
    offerItemId:
      typeof src.offerItemId === 'string' && src.offerItemId.trim() ? src.offerItemId.trim() : null,
    offerPrice: Math.max(1, Math.round(Number(src.offerPrice) || DEFAULT_CHECKIN_CONFIG.offerPrice)),
    highlightAfterMin: hot,
    whoCanSend: src.whoCanSend === 'owner' ? 'owner' : 'all',
    closeHourIst: Number.isFinite(closeHr) && closeHr >= 0 && closeHr <= 23 ? closeHr : 23,
  };
}

function getIstHour(date = new Date()): number {
  const parts = new Intl.DateTimeFormat('en-IN', {
    timeZone: 'Asia/Kolkata',
    hour: 'numeric',
    hour12: false,
  }).formatToParts(date);
  const h = Number(parts.find((p) => p.type === 'hour')?.value ?? 0);
  return h === 24 ? 0 : h;
}

function getIstDayStart(daysAgo = 0): Date {
  const istOffsetMs = 5.5 * 60 * 60 * 1000;
  const istNow = new Date(Date.now() + istOffsetMs);
  istNow.setUTCHours(0, 0, 0, 0);
  istNow.setUTCDate(istNow.getUTCDate() - daysAgo);
  return new Date(istNow.getTime() - istOffsetMs);
}

export async function sendOrderWebPush(
  prisma: any,
  orderId: string,
  subscription: unknown,
  payload: { title: string; body: string; url: string; tag?: string }
): Promise<boolean> {
  const sub = subscription as PushSubscription | null;
  if (!vapidReady || !webpush || !sub?.endpoint || !sub?.keys?.p256dh) {
    return false;
  }
  try {
    await webpush.sendNotification(sub, JSON.stringify(payload), { TTL: 1800 });
    return true;
  } catch (err: any) {
    if (err?.statusCode === 404 || err?.statusCode === 410) {
      await prisma.order
        .update({ where: { id: orderId }, data: { pushSubscription: null } })
        .catch(() => {});
    } else {
      console.error('[WebPush] Delivery failed:', err?.statusCode || err?.message);
    }
    return false;
  }
}

export function createCheckinRouter(prisma: any, authMiddlewares: RequestHandler[]): Router {
  const router = Router();

  // 1. Get vendor check-in settings + live menu items
  router.get(
    '/api/vendors/:vendorId/checkin-config',
    ...authMiddlewares,
    async (req: Request, res: Response) => {
      try {
        const vendorId = String((req as any).vendorId || paramStr(req.params.vendorId));
        const [vendor, menuItems] = await Promise.all([
          prisma.vendor.findUnique({
            where: { id: vendorId },
            select: { id: true, name: true, checkinConfig: true },
          }),
          prisma.menuItem.findMany({
            where: { vendorId },
            select: { id: true, name: true, price: true, available: true },
            orderBy: { name: 'asc' },
          }),
        ]);
        if (!vendor) return res.status(404).json({ error: 'Vendor not found' });

        const config = mergeCheckinConfig(vendor.checkinConfig);
        if (!config.offerItemId && menuItems.length > 0) {
          config.offerItemId = menuItems[0].id;
          config.offerPrice = Math.max(1, Math.round(Number(menuItems[0].price) * 0.85));
        }
        return res.json({ config, menuItems, storeName: vendor.name });
      } catch (err) {
        console.error('GET checkin-config error:', err);
        return res.status(500).json({ error: 'Failed to load check-in config' });
      }
    }
  );

  // 2. Save vendor check-in settings
  router.patch(
    '/api/vendors/:vendorId/checkin-config',
    ...authMiddlewares,
    async (req: Request, res: Response) => {
      try {
        const vendorId = String((req as any).vendorId || paramStr(req.params.vendorId));
        const next = mergeCheckinConfig(req.body);
        await prisma.vendor.update({
          where: { id: vendorId },
          data: { checkinConfig: next },
        });
        return res.json({ ok: true, config: next });
      } catch (err) {
        console.error('PATCH checkin-config error:', err);
        return res.status(500).json({ error: 'Failed to save check-in config' });
      }
    }
  );

  // 3. Completed History check-in board + 7-day weekly KPIs
  router.get(
    '/api/vendors/:vendorId/checkin-history',
    ...authMiddlewares,
    async (req: Request, res: Response) => {
      try {
        const vendorId = String((req as any).vendorId || paramStr(req.params.vendorId));
        const rawDays = Number(req.query.days);
        if (Number.isFinite(rawDays) && rawDays > 0) {
          const clampedDays = Math.min(365, Math.max(1, Math.floor(rawDays)));
          const rangeStart = getIstDayStart(clampedDays - 1);

          const [completedOrders, reorderOrders] = await Promise.all([
            prisma.order.findMany({
              where: {
                vendorId,
                kitchenStatus: 'completed',
                OR: [{ servedAt: { gte: rangeStart } }, { createdAt: { gte: rangeStart } }],
              },
              select: {
                id: true,
                createdAt: true,
                servedAt: true,
                total: true,
                tableId: true,
                customerPhone: true,
                pushSubscription: true,
                reminderSentAt: true,
                offerSentAt: true,
                visitedAt: true,
              },
              orderBy: { createdAt: 'desc' },
            }),
            prisma.order.findMany({
              where: {
                vendorId,
                checkinParentOrderId: { not: null },
                createdAt: { gte: rangeStart },
              },
              select: {
                total: true,
                checkinParentOrderId: true,
              },
            }),
          ]);

          const reorderedByParent: Record<string, number> = {};
          for (const r of reorderOrders) {
            if (!r.checkinParentOrderId) continue;
            reorderedByParent[r.checkinParentOrderId] =
              (reorderedByParent[r.checkinParentOrderId] || 0) + Number(r.total || 0);
          }

          const orders = completedOrders.map((o: any) => ({
            id: o.id,
            servedAt: o.servedAt || o.createdAt,
            total: Number(o.total || 0),
            tableId: o.tableId || null,
            customerPhone: o.customerPhone || '',
            hasPush: Boolean(o.pushSubscription),
            reminderSentAt: o.reminderSentAt,
            offerSentAt: o.offerSentAt,
            visitedAt: o.visitedAt,
            reorderedAmount: reorderedByParent[o.id] || 0,
          }));

          return res.json({ orders });
        }
        const todayStart = getIstDayStart(0);
        const weekStart = getIstDayStart(6);

        const [vendor, todayCompleted, weekOrders] = await Promise.all([
          prisma.vendor.findUnique({
            where: { id: vendorId },
            select: { name: true, checkinConfig: true },
          }),
          prisma.order.findMany({
            where: {
              vendorId,
              kitchenStatus: 'completed',
              OR: [{ servedAt: { gte: todayStart } }, { createdAt: { gte: todayStart } }],
            },
            include: { items: true },
            orderBy: { createdAt: 'desc' },
          }),
          prisma.order.findMany({
            where: { vendorId, createdAt: { gte: weekStart } },
            select: {
              id: true,
              total: true,
              reminderSentAt: true,
              offerSentAt: true,
              checkinParentOrderId: true,
            },
          }),
        ]);

        const config = mergeCheckinConfig(vendor?.checkinConfig);

        let offerItem: { id: string; name: string; price: number; available: boolean } | null = null;
        if (config.offerItemId) {
          offerItem = await prisma.menuItem.findFirst({
            where: { id: config.offerItemId, vendorId },
            select: { id: true, name: true, price: true, available: true },
          });
        }

        const reorderedByParent: Record<string, number> = {};
        let weekSent = 0;
        let weekAgain = 0;
        let weekExtraSales = 0;

        for (const o of weekOrders) {
          if (o.reminderSentAt) weekSent += 1;
          if (o.offerSentAt) weekSent += 1;
          if (o.checkinParentOrderId) {
            const amt = Number(o.total || 0);
            reorderedByParent[o.checkinParentOrderId] =
              (reorderedByParent[o.checkinParentOrderId] || 0) + amt;
            weekAgain += 1;
            weekExtraSales += amt;
          }
        }

        const orders = todayCompleted
          .map((o: any) => ({
            id: o.id,
            createdAt: o.createdAt,
            servedAt: o.servedAt || o.createdAt,
            paymentMode: o.paymentMode,
            kitchenStatus: o.kitchenStatus,
            total: Number(o.total || 0),
            token: o.token,
            tableId: o.tableId || null,
            customerName: o.customerName || 'Walk-in',
            customerPhone: o.customerPhone || '',
            items: o.items || [],
            hasPush: Boolean(o.pushSubscription),
            reminderSentAt: o.reminderSentAt,
            offerSentAt: o.offerSentAt,
            visitedAt: o.visitedAt,
            reorderedAmount: reorderedByParent[o.id] || 0,
          }))
          .sort(
            (a: any, b: any) =>
              new Date(b.servedAt).getTime() - new Date(a.servedAt).getTime()
          );

        return res.json({
          config,
          offerItem,
          weeklyStats: {
            sent: weekSent,
            again: weekAgain,
            extraSales: Math.round(weekExtraSales),
          },
          orders,
        });
      } catch (err) {
        console.error('GET checkin-history error:', err);
        return res.status(500).json({ error: 'Failed to load check-in history' });
      }
    }
  );

  // 4. Send Reminder, Send Offer, or Mark Visited
  router.post(
    '/api/vendors/:vendorId/orders/:orderId/checkin',
    ...authMiddlewares,
    async (req: Request, res: Response) => {
      try {
        const vendorId = String((req as any).vendorId || paramStr(req.params.vendorId));
        const orderId = paramStr(req.params.orderId);
        const action = req.body?.action as 'rem' | 'off' | 'visit';
        if (!['rem', 'off', 'visit'].includes(action)) {
          return res.status(400).json({ error: 'Invalid check-in action' });
        }

        const [vendor, order] = await Promise.all([
          prisma.vendor.findUnique({
            where: { id: vendorId },
            select: { name: true, checkinConfig: true },
          }),
          prisma.order.findFirst({ where: { id: orderId, vendorId } }),
        ]);
        if (!vendor || !order) return res.status(404).json({ error: 'Order not found' });

        const now = new Date();
        if (action === 'visit') {
          const updated = await prisma.order.update({
            where: { id: order.id },
            data: { visitedAt: now },
          });
          return res.json({ ok: true, pushDelivered: false, visitedAt: updated.visitedAt });
        }

        const config = mergeCheckinConfig(vendor.checkinConfig);
        if (!config.enabled) {
          return res.status(400).json({ error: 'Table check-in is disabled in settings' });
        }

        const currentIstHour = getIstHour(now);
        if (currentIstHour >= config.closeHourIst) {
          return res
            .status(400)
            .json({ error: `Quiet hours active (after ${config.closeHourIst}:00 IST)` });
        }

        if (action === 'rem' && order.reminderSentAt) {
          return res.status(409).json({ error: 'Reminder already sent for this order' });
        }
        if (action === 'off' && order.offerSentAt) {
          return res.status(409).json({ error: 'Offer already sent for this order' });
        }

        let title = config.reminderMsg;
        let body = `From ${vendor.name} — tap to order more to Token #${order.token}`;

        if (action === 'off') {
          const offerItem = config.offerItemId
            ? await prisma.menuItem.findFirst({ where: { id: config.offerItemId, vendorId } })
            : null;
          if (!offerItem || offerItem.available === false) {
            return res.status(409).json({ error: 'Offer item is currently sold out' });
          }
          title = `Offer for you · ₹${config.offerPrice}`;
          body = OFFER_TEMPLATES[config.offerTemplateIdx]
            .replace('{i}', offerItem.name)
            .replace('{p}', String(config.offerPrice));
        }

        const updateField = action === 'rem' ? { reminderSentAt: now } : { offerSentAt: now };
        await prisma.order.update({ where: { id: order.id }, data: updateField });

        const pushDelivered = await sendOrderWebPush(prisma, order.id, order.pushSubscription, {
          title,
          body,
          url: `/?vendor=${encodeURIComponent(vendorId)}&orderId=${encodeURIComponent(orderId)}&checkin=${action}`,
          tag: `ou-${action}-${orderId}`,
        });

        return res.json({
          ok: true,
          pushDelivered,
          sentAt: now.toISOString(),
          messageText: `${title} — ${body}`,
        });
      } catch (err) {
        console.error('POST checkin error:', err);
        return res.status(500).json({ error: 'Failed to send check-in' });
      }
    }
  );

  return router;
}