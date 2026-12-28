import crypto from 'crypto';
import express, { Request, Response, RequestHandler } from 'express';
import { Prisma, PrismaClient } from '@prisma/client';
import {
  checkPinRateLimit,
  clearPinFailures,
  isWeakPin,
  logVendorAction,
  recordPinFailure,
} from '../utils/wave1Helpers';
import {
  normalizeIndianMobile,
  sanitizePrinterSettings,
  sendPinResetEmail,
} from '../utils/wave2Validation';

interface AuthedRequest extends Request {
  auth?: { userId?: string | null };
  vendorId?: string;
}

type ParsedActionRow = {
  eventId: string;
  logRow: Prisma.ActionLogCreateManyInput;
  metaObj: Record<string, unknown> | null;
};

function paramStr(val: string | string[] | undefined): string {
  if (!val) return '';
  return Array.isArray(val) ? String(val[0] || '') : String(val);
}

function isRiskyAction(ev: {
  type: string;
  amount?: number | null;
  meta?: Record<string, unknown> | null;
}): boolean {
  const meta = ev.meta && typeof ev.meta === 'object' ? ev.meta : {};
  const amt = Number(ev.amount) || 0;

  if (ev.type === 'UNDO_PAID' || ev.type === 'EXPENSE_DELETE') return true;
  if (ev.type === 'ORDER_CANCEL' && (meta.stage === 'afterPaid' || meta.stage === 'afterReady')) return true;
  if (ev.type === 'BILL_REPRINT' && Number(meta.n) >= 2) return true;
  if (ev.type === 'DISCOUNT' && (amt > 20 || Number(meta.pct) > 15)) return true;
  if (ev.type === 'EXPENSE_ADD' && amt > 500) return true;
  if (ev.type === 'DAY_CLOSE' && Math.abs(Number(meta.diff) || 0) > 50) return true;
  return false;
}

const LEAD_WINDOW_MS = 10 * 60 * 1000;
const LEAD_MAX_PER_IP = 8;
const leadHits = new Map<string, { count: number; start: number }>();

export function createWave2Router(
  prisma: PrismaClient,
  ownerGuards: RequestHandler[],
  deps: {
    hashPin: (pin: string) => string;
    verifyPin: (pin: string, stored: string) => { valid: boolean; needsUpgrade: boolean };
  }
) {
  const router = express.Router();

  // --- BE-10 & BE-27: Public Website Demo Lead Capture ---
  router.post('/api/leads', async (req: Request, res: Response) => {
    try {
      const ip = String(req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
      const now = Date.now();
      const hit = leadHits.get(ip);
      if (hit && now - hit.start < LEAD_WINDOW_MS && hit.count >= LEAD_MAX_PER_IP) {
        return res.status(429).json({ error: 'Too many requests. Please try again later.' });
      }
      leadHits.set(
        ip,
        !hit || now - hit.start >= LEAD_WINDOW_MS
          ? { count: 1, start: now }
          : { count: hit.count + 1, start: hit.start }
      );

      const name = String(req.body?.name || '').trim().slice(0, 80);
      const phone = normalizeIndianMobile(String(req.body?.phone || ''));
      if (!name) return res.status(400).json({ error: 'Name is required' });
      if (!phone) return res.status(400).json({ error: 'Enter a valid 10-digit Indian mobile number' });

      const rawPlan = typeof req.body?.plan === 'string' ? req.body.plan.trim().slice(0, 40) : null;
      const lead = await prisma.lead.create({
        data: {
          name,
          phone,
          business: req.body?.business ? String(req.body.business).trim().slice(0, 120) : null,
          type: req.body?.type ? String(req.body.type).trim().slice(0, 60) : null,
          plan: rawPlan || null,
          message: req.body?.message ? String(req.body.message).trim().slice(0, 1000) : null,
          source: String(req.body?.source || 'landing').trim().slice(0, 40),
        },
        select: { id: true },
      });

      return res.status(201).json({ success: true, id: lead.id });
    } catch (err: any) {
      console.error('Lead capture error:', err?.message || err);
      return res.status(500).json({ error: 'Could not save demo request' });
    }
  });

  // --- BE-3 & BE-24: Shared Per-Stall Printer & GST Settings ---
  router.get('/api/vendors/:vendorId/printer-settings', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const vendor = await prisma.vendor.findUnique({
        where: { id: req.vendorId! },
        select: { printerSettings: true },
      });
      if (!vendor?.printerSettings) return res.status(404).json({ error: 'none' });
      return res.json({ settings: vendor.printerSettings });
    } catch {
      return res.status(500).json({ error: 'Failed to load printer settings' });
    }
  });

  router.put('/api/vendors/:vendorId/printer-settings', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const parsed = sanitizePrinterSettings(req.body || {});
      if (!parsed.ok) return res.status(400).json({ error: parsed.error });

      await prisma.vendor.update({
        where: { id: req.vendorId! },
        data: { printerSettings: parsed.settings as unknown as Prisma.InputJsonValue },
      });
      return res.json({ success: true, settings: parsed.settings });
    } catch {
      return res.status(500).json({ error: 'Failed to save printer settings' });
    }
  });

  // --- BE-26: Forgot Owner PIN (6-digit Email OTP, 10-min Expiry, Rate-Limited) ---
  router.post('/api/vendors/:vendorId/pin/reset-request', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const rateKey = `pinreset-req:${req.vendorId!}`;
      const limit = checkPinRateLimit(rateKey);
      if (limit.blocked) {
        return res.status(429).json({
          success: false,
          error: `Too many reset requests. Wait ${Math.ceil(limit.retryAfterSec / 60)} min.`,
        });
      }

      const vendor = await prisma.vendor.findUnique({
        where: { id: req.vendorId! },
        select: { email: true, name: true, storeName: true },
      });
      if (!vendor?.email || vendor.email.endsWith('@pending-setup.com')) {
        return res.status(400).json({ success: false, error: 'No verified login email found for this account' });
      }

      const code = String(crypto.randomInt(100000, 1000000));
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

      await sendPinResetEmail(vendor.email, code, vendor.name || vendor.storeName || 'your stall');

      await prisma.vendor.update({
        where: { id: req.vendorId! },
        data: {
          pinResetCodeHash: deps.hashPin(code),
          pinResetExpiresAt: expiresAt,
        },
      });
      recordPinFailure(rateKey);

      const [local, domain] = vendor.email.split('@');
      const masked = local && domain ? `${local.slice(0, 2)}***@${domain}` : 'login email';
      return res.json({ success: true, sentTo: masked });
    } catch (err: any) {
      if (err?.statusCode) return res.status(err.statusCode).json({ success: false, error: err.message });
      console.error('PIN reset-request error:', err?.message || err);
      return res.status(500).json({ success: false, error: 'Could not send reset code' });
    }
  });

  router.post('/api/vendors/:vendorId/pin/reset', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const rateKey = `pinreset-verify:${req.vendorId!}`;
      const limit = checkPinRateLimit(rateKey);
      if (limit.blocked) {
        return res.status(429).json({
          success: false,
          error: `Too many wrong codes. Wait ${Math.ceil(limit.retryAfterSec / 60)} min.`,
        });
      }

      const code = String(req.body?.code || '').trim();
      const pin = String(req.body?.pin || '').trim();
      if (!/^\d{6}$/.test(code)) return res.status(400).json({ success: false, error: 'Enter the 6-digit code' });
      if (!/^\d{4}$/.test(pin)) return res.status(400).json({ success: false, error: 'PIN must be exactly 4 digits' });
      if (isWeakPin(pin)) return res.status(400).json({ success: false, error: 'Choose a less obvious 4-digit PIN' });

      const vendor = await prisma.vendor.findUnique({
        where: { id: req.vendorId! },
        select: { pinResetCodeHash: true, pinResetExpiresAt: true },
      });
      if (!vendor?.pinResetCodeHash || !vendor.pinResetExpiresAt || vendor.pinResetExpiresAt < new Date()) {
        return res.status(400).json({ success: false, error: 'Reset code is missing or expired' });
      }

      const { valid } = deps.verifyPin(code, vendor.pinResetCodeHash);
      if (!valid) {
        const fail = recordPinFailure(rateKey);
        return res.status(fail.locked ? 429 : 400).json({
          success: false,
          error: fail.locked ? 'Too many wrong codes. Locked for 15 minutes.' : 'Wrong or expired code',
        });
      }

      clearPinFailures(rateKey);
      clearPinFailures(`owner:${req.vendorId!}`);

      await prisma.vendor.update({
        where: { id: req.vendorId! },
        data: {
          masterPin: deps.hashPin(pin),
          pinResetCodeHash: null,
          pinResetExpiresAt: null,
        },
      });

      return res.json({ success: true });
    } catch {
      return res.status(500).json({ success: false, error: 'Could not reset PIN' });
    }
  });

  // --- BE-15, BE-25 & BE-28: Staff Accounts CRUD + Hashed PIN Verify ---
  router.get('/api/vendors/:vendorId/staff', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const [vendor, rows] = await Promise.all([
        prisma.vendor.findUnique({ where: { id: req.vendorId! }, select: { name: true } }),
        prisma.staffMember.findMany({
          where: { vendorId: req.vendorId! },
          select: { id: true, name: true, role: true },
          orderBy: { createdAt: 'asc' },
        }),
      ]);

      const ownerName = `${(vendor?.name || 'Owner').trim()} (owner)`;
      return res.json({
        staff: [...rows, { id: 'st_owner', name: ownerName, role: 'owner' }],
      });
    } catch {
      return res.status(500).json({ error: 'Failed to load staff list' });
    }
  });

  router.post('/api/vendors/:vendorId/staff', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const name = String(req.body?.name || '').trim().slice(0, 40);
      const pin = String(req.body?.pin || '').trim();
      if (!name) return res.status(400).json({ error: 'Staff name is required' });
      if (!/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'PIN must be exactly 4 digits' });
      if (isWeakPin(pin)) return res.status(400).json({ error: 'Choose a less obvious 4-digit PIN' });

      const created = await prisma.$transaction(async (tx) => {
        const member = await tx.staffMember.create({
          data: {
            vendorId: req.vendorId!,
            name,
            role: 'staff',
            pinHash: deps.hashPin(pin),
          },
          select: { id: true, name: true, role: true },
        });
        await logVendorAction(tx, {
          vendorId: req.vendorId!,
          type: 'STAFF_CHANGE',
          actorId: req.auth?.userId ?? null,
          staffId: 'st_owner',
          staffName: 'Owner',
          text: `Added ${member.name}`,
          meta: { change: 'added', targetStaffId: member.id, targetName: member.name },
        });
        return member;
      });

      return res.status(201).json({ success: true, staff: created });
    } catch (err: any) {
      if (err?.code === 'P2002') return res.status(409).json({ error: 'A staff member with this name already exists' });
      return res.status(500).json({ error: 'Failed to add staff member' });
    }
  });

  router.patch('/api/vendors/:vendorId/staff/:staffId', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const staffId = paramStr(req.params.staffId);
      if (staffId === 'st_owner') return res.status(400).json({ success: false, error: 'owner' });

      const existing = await prisma.staffMember.findFirst({
        where: { id: staffId, vendorId: req.vendorId! },
      });
      if (!existing) return res.status(404).json({ success: false, error: 'Staff member not found' });

      const updateData: { name?: string; pinHash?: string } = {};
      const logParts: string[] = [];

      if (req.body?.name !== undefined) {
        const cleanName = String(req.body.name || '').trim().slice(0, 40);
        if (!cleanName) return res.status(400).json({ error: 'Staff name cannot be empty' });
        updateData.name = cleanName;
        logParts.push(`Renamed ${existing.name} to ${cleanName}`);
      }
      if (req.body?.pin !== undefined) {
        const pin = String(req.body.pin || '').trim();
        if (!/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'PIN must be exactly 4 digits' });
        if (isWeakPin(pin)) return res.status(400).json({ error: 'Choose a less obvious 4-digit PIN' });
        updateData.pinHash = deps.hashPin(pin);
        logParts.push(`Reset PIN for ${updateData.name || existing.name}`);
      }
      if (!Object.keys(updateData).length) {
        return res.status(400).json({ error: 'Nothing to update' });
      }

      await prisma.$transaction(async (tx) => {
        await tx.staffMember.update({ where: { id: existing.id }, data: updateData });
        await logVendorAction(tx, {
          vendorId: req.vendorId!,
          type: 'STAFF_CHANGE',
          actorId: req.auth?.userId ?? null,
          staffId: 'st_owner',
          staffName: 'Owner',
          text: logParts.join('; '),
          meta: { change: updateData.pinHash ? 'pin_reset' : 'renamed', targetStaffId: existing.id },
        });
      });

      clearPinFailures(`staff:${req.vendorId!}:${existing.id}`);
      return res.json({ success: true });
    } catch (err: any) {
      if (err?.code === 'P2002') return res.status(409).json({ error: 'A staff member with this name already exists' });
      return res.status(500).json({ error: 'Failed to update staff member' });
    }
  });

  router.delete('/api/vendors/:vendorId/staff/:staffId', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const staffId = paramStr(req.params.staffId);
      if (staffId === 'st_owner') return res.status(400).json({ success: false, error: 'owner' });

      const removed = await prisma.$transaction(async (tx) => {
        const existing = await tx.staffMember.findFirst({
          where: { id: staffId, vendorId: req.vendorId! },
        });
        if (!existing) return null;

        await tx.staffMember.delete({ where: { id: existing.id } });
        await logVendorAction(tx, {
          vendorId: req.vendorId!,
          type: 'STAFF_CHANGE',
          actorId: req.auth?.userId ?? null,
          staffId: 'st_owner',
          staffName: 'Owner',
          text: `Removed ${existing.name}`,
          meta: { change: 'removed', targetStaffId: existing.id, targetName: existing.name },
        });
        return existing;
      });

      if (!removed) return res.status(404).json({ success: false, error: 'Staff member not found' });
      return res.json({ success: true });
    } catch {
      return res.status(500).json({ error: 'Failed to remove staff member' });
    }
  });

  router.post('/api/vendors/:vendorId/staff/verify', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const staffId = String(req.body?.staffId || '').trim();
      const pin = String(req.body?.pin || '').trim();
      if (!staffId || !pin) return res.status(400).json({ success: false, error: 'staffId and pin are required' });

      const rateKey = staffId === 'st_owner' ? `owner:${req.vendorId!}` : `staff:${req.vendorId!}:${staffId}`;
      const limit = checkPinRateLimit(rateKey);
      if (limit.blocked) {
        return res.status(429).json({
          success: false,
          error: `Too many wrong tries. Wait ${Math.ceil(limit.retryAfterSec / 60)} min.`,
        });
      }

      if (staffId === 'st_owner') {
        const vendor = await prisma.vendor.findUnique({
          where: { id: req.vendorId! },
          select: { masterPin: true },
        });
        if (!vendor?.masterPin) {
          return res.status(400).json({ success: false, isSetupRequired: true, error: 'Owner PIN not set yet' });
        }

        const { valid, needsUpgrade } = deps.verifyPin(pin, vendor.masterPin);
        if (!valid) {
          const fail = recordPinFailure(rateKey);
          return res.status(fail.locked ? 429 : 401).json({ success: false, error: 'Wrong PIN' });
        }
        clearPinFailures(rateKey);
        if (needsUpgrade) {
          await prisma.vendor.update({ where: { id: req.vendorId! }, data: { masterPin: deps.hashPin(pin) } });
        }
        return res.json({ success: true });
      }

      const staff = await prisma.staffMember.findFirst({
        where: { id: staffId, vendorId: req.vendorId! },
        select: { id: true, pinHash: true },
      });
      if (!staff) return res.status(404).json({ success: false, error: 'Staff not found' });

      const { valid } = deps.verifyPin(pin, staff.pinHash);
      if (!valid) {
        const fail = recordPinFailure(rateKey);
        return res.status(fail.locked ? 429 : 401).json({ success: false, error: 'Wrong PIN' });
      }

      clearPinFailures(rateKey);
      return res.json({ success: true });
    } catch {
      return res.status(500).json({ success: false, error: 'Failed to verify staff PIN' });
    }
  });

  // --- BE-16 + BE-17: Append-Only Staff Action Log + Risky Owner Alert Creation ---
  router.post('/api/vendors/:vendorId/action-log', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const rawEvents: unknown[] = Array.isArray(req.body?.events) ? req.body.events : [];
      if (rawEvents.length === 0) return res.json({ success: true, stored: 0 });

      const now = new Date();
      const parsedRows: ParsedActionRow[] = rawEvents.slice(0, 200).map((raw) => {
        const ev = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
        const parsedTime =
          typeof ev.occurredAt === 'string' && !Number.isNaN(new Date(ev.occurredAt).getTime())
            ? new Date(ev.occurredAt)
            : now;
        const amt =
          ev.amount !== undefined && ev.amount !== null && ev.amount !== ''
            ? Number(ev.amount)
            : NaN;
        const eventId =
          typeof ev.id === 'string' && ev.id.trim()
            ? ev.id.trim().slice(0, 80)
            : crypto.randomUUID();
        const metaObj =
          ev.meta && typeof ev.meta === 'object' && !Array.isArray(ev.meta)
            ? (ev.meta as Record<string, unknown>)
            : null;

        return {
          eventId,
          logRow: {
            id: eventId,
            vendorId: req.vendorId!,
            type: typeof ev.type === 'string' && ev.type.trim() ? ev.type.trim().slice(0, 48) : 'UNKNOWN',
            actorId: req.auth?.userId ?? null,
            staffId:
              typeof ev.staffId === 'string' && ev.staffId.trim()
                ? ev.staffId.trim().slice(0, 64)
                : req.header('x-staff-id') || null,
            staffName:
              typeof ev.staffName === 'string' && ev.staffName.trim()
                ? ev.staffName.trim().slice(0, 64)
                : null,
            deviceId:
              typeof ev.deviceId === 'string' && ev.deviceId.trim()
                ? ev.deviceId.trim().slice(0, 64)
                : req.header('x-device-id') || null,
            orderId:
              typeof ev.orderId === 'string' && ev.orderId.trim()
                ? ev.orderId.trim().slice(0, 80)
                : null,
            amount: Number.isFinite(amt) ? amt : null,
            text:
              typeof ev.text === 'string' && ev.text.trim()
                ? ev.text.trim().slice(0, 240)
                : null,
            ...(metaObj ? { meta: metaObj as Prisma.InputJsonValue } : {}),
            occurredAt: parsedTime,
            receivedAt: now,
          },
          metaObj,
        };
      });

      const alertRows: Prisma.OwnerAlertCreateManyInput[] = parsedRows
        .filter(({ logRow, metaObj }) =>
          isRiskyAction({ type: logRow.type, amount: logRow.amount, meta: metaObj })
        )
        .map(({ eventId, logRow, metaObj }) => ({
          id: `al_${eventId}`.slice(0, 84),
          vendorId: req.vendorId!,
          eventId,
          type: logRow.type,
          staffName: logRow.staffName ?? null,
          orderToken:
            metaObj?.token !== undefined && metaObj?.token !== null
              ? String(metaObj.token).slice(0, 24)
              : null,
          amount: logRow.amount ?? null,
          text: logRow.text ?? null,
          ack: false,
          createdAt: now,
        }));

      const inserted = await prisma.$transaction(async (tx) => {
        const resLog = await tx.actionLog.createMany({
          data: parsedRows.map((p) => p.logRow),
          skipDuplicates: true,
        });
        if (alertRows.length > 0) {
          await tx.ownerAlert.createMany({
            data: alertRows,
            skipDuplicates: true,
          });
        }
        return resLog.count;
      });

      return res.json({ success: true, stored: inserted });
    } catch (err: any) {
      console.error('Action log POST error:', err?.message || err);
      return res.status(500).json({ error: 'Failed to store action log' });
    }
  });

  router.get('/api/vendors/:vendorId/action-log', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const dateParam = typeof req.query.date === 'string' ? req.query.date.trim() : '';
      let dateFilter: { gte: Date; lt: Date } | undefined;

      if (/^\d{4}-\d{2}-\d{2}$/.test(dateParam)) {
        const startIst = new Date(`${dateParam}T00:00:00.000+05:30`);
        const endIst = new Date(startIst.getTime() + 24 * 60 * 60 * 1000);
        dateFilter = { gte: startIst, lt: endIst };
      }

      const events = await prisma.actionLog.findMany({
        where: {
          vendorId: req.vendorId!,
          ...(dateFilter ? { occurredAt: dateFilter } : {}),
        },
        orderBy: { occurredAt: 'asc' },
        take: 1000,
      });

      return res.json({ events });
    } catch {
      return res.status(500).json({ error: 'Failed to load action log' });
    }
  });

  // --- BE-17: Owner Alerts Feed & Acknowledge ---
  router.get('/api/vendors/:vendorId/owner-alerts', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const sinceRaw = typeof req.query.since === 'string' ? req.query.since.trim() : '';
      const sinceDate =
        sinceRaw && !Number.isNaN(new Date(sinceRaw).getTime()) ? new Date(sinceRaw) : null;

      const istNow = new Date(Date.now() + 330 * 60 * 1000);
      const istTodayKey = istNow.toISOString().slice(0, 10);
      const startOfIstToday = new Date(`${istTodayKey}T00:00:00.000+05:30`);

      const rows = await prisma.ownerAlert.findMany({
        where: {
          vendorId: req.vendorId!,
          ...(sinceDate
            ? { createdAt: { gt: sinceDate } }
            : { OR: [{ ack: false }, { createdAt: { gte: startOfIstToday } }] }),
        },
        orderBy: { createdAt: 'asc' },
        take: 100,
      });

      return res.json({
        alerts: rows.map((a) => ({
          id: a.id,
          eventId: a.eventId,
          type: a.type,
          staffName: a.staffName ?? undefined,
          orderToken: a.orderToken ?? undefined,
          amount: a.amount ?? undefined,
          text: a.text ?? undefined,
          at: a.createdAt.toISOString(),
          ack: a.ack,
        })),
      });
    } catch (err: any) {
      console.error('Owner alerts GET error:', err?.message || err);
      return res.status(500).json({ error: 'Failed to load owner alerts' });
    }
  });

  router.post('/api/vendors/:vendorId/owner-alerts/:alertId/ack', ...ownerGuards, async (req: AuthedRequest, res: Response) => {
    try {
      const alertId = paramStr(req.params.alertId);
      const updated = await prisma.ownerAlert.updateMany({
        where: { id: alertId, vendorId: req.vendorId! },
        data: { ack: true, ackAt: new Date() },
      });
      if (updated.count !== 1) return res.status(404).json({ error: 'Alert not found' });
      return res.json({ success: true });
    } catch {
      return res.status(500).json({ error: 'Failed to acknowledge alert' });
    }
  });

  return router;
}