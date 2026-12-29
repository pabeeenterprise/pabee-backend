import crypto from 'crypto';
import { Router, type Request, type Response } from 'express';
import type { PrismaClient } from '@prisma/client';

const VALID_PURPOSES = new Set(['order_updates', 'offers', 'personalisation']);

function normalizeIndianPhone(raw: unknown): string | null {
  const digits = String(raw || '').replace(/\D/g, '');
  let ten = digits;
  if (digits.length === 12 && digits.startsWith('91')) ten = digits.slice(2);
  else if (digits.length === 11 && digits.startsWith('0')) ten = digits.slice(1);
  return /^[6-9]\d{9}$/.test(ten) ? ten : null;
}

function hashOtp(phone: string, code: string): string {
  return crypto.createHash('sha256').update(`${phone}:${code}`).digest('hex');
}

function safeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

async function verifyGoogleIdToken(
  idToken: string,
): Promise<{ email: string; sub: string; name?: string } | null> {
  try {
    const resp = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`,
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as Record<string, unknown>;
    const verified = data.email_verified === 'true' || data.email_verified === true;
    const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
    const sub = typeof data.sub === 'string' ? data.sub.trim() : '';
    if (!verified || !email || !sub) return null;

    const expectedAud = process.env.GOOGLE_CLIENT_ID?.trim();
    if (expectedAud && data.aud !== expectedAud) return null;

    const name = typeof data.name === 'string' ? data.name.trim().slice(0, 80) : undefined;
    return { email, sub, name };
  } catch {
    return null;
  }
}

async function sendWhatsappOtp(phone: string, code: string): Promise<{ sent: boolean; error?: string }> {
  const token = process.env.WHATSAPP_ACCESS_TOKEN?.trim();
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID?.trim();

  if (token && phoneNumberId) {
    const templateName = process.env.WHATSAPP_OTP_TEMPLATE?.trim();
    const payload = templateName
      ? {
          messaging_product: 'whatsapp',
          to: `91${phone}`,
          type: 'template',
          template: {
            name: templateName,
            language: { code: 'en' },
            components: [
              { type: 'body', parameters: [{ type: 'text', text: code }] },
            ],
          },
        }
      : {
          messaging_product: 'whatsapp',
          to: `91${phone}`,
          type: 'text',
          text: { body: `Your OrderUstaad verification code is ${code}. Valid for 10 minutes.` },
        };

    const resp = await fetch(`https://graph.facebook.com/v20.0/${phoneNumberId}/messages`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => '');
      console.error('BE-23 WhatsApp API error:', resp.status, txt);
      return { sent: false, error: 'Could not send WhatsApp OTP right now' };
    }
    return { sent: true };
  }

  if (process.env.ALLOW_DEV_OTP === 'true') {
    console.log(`[BE-23 DEV OTP] phone=+91${phone} otp=${code}`);
    return { sent: true };
  }

  return { sent: false, error: 'WhatsApp OTP delivery is not configured yet' };
}

async function buildCustomerPayload(prisma: PrismaClient, customerId: string) {
  const customer = await prisma.customer.findUnique({
    where: { id: customerId },
    include: { consents: true },
  });
  if (!customer) return null;

  let orderCount = 0;
  if (customer.phone && customer.phoneVerified) {
    orderCount = await prisma.order.count({
      where: {
        vendorId: customer.vendorId,
        status: { not: 'cancelled' },
        customerPhone: { endsWith: customer.phone },
      },
    });
  }

  const consents: Record<string, { granted: boolean }> = {};
  for (const c of customer.consents) {
    consents[c.purpose] = { granted: c.granted };
  }

  return {
    customerId: customer.id,
    orderCount,
    profile: {
      ...(customer.name ? { name: customer.name } : {}),
      vegOnly: customer.vegOnly,
      google: customer.googleEmail ? { email: customer.googleEmail } : null,
      phone: customer.phone || null,
      phoneVerified: customer.phoneVerified,
    },
    consents,
  };
}

export function createCustomersRouter(prisma: PrismaClient) {
  const router = Router();

  // BE-23: Identify or create per-stall customer by deviceId
  router.post('/api/customers/identify', async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.body?.vendorId || '').trim();
      const deviceId = String(req.body?.deviceId || '').trim().slice(0, 128);
      if (!vendorId || !deviceId) {
        return res.status(400).json({ error: 'vendorId and deviceId are required' });
      }

      const vendor = await prisma.vendor.findUnique({
        where: { id: vendorId },
        select: { id: true },
      });
      if (!vendor) return res.status(404).json({ error: 'Vendor not found' });

      let link = await prisma.customerDevice.findUnique({
        where: { vendorId_deviceId: { vendorId, deviceId } },
        select: { customerId: true },
      });

      if (!link) {
        try {
          const created = await prisma.$transaction(async (tx) => {
            const cust = await tx.customer.create({ data: { vendorId } });
            await tx.customerDevice.create({
              data: { vendorId, deviceId, customerId: cust.id },
            });
            return cust;
          });
          link = { customerId: created.id };
        } catch {
          link = await prisma.customerDevice.findUnique({
            where: { vendorId_deviceId: { vendorId, deviceId } },
            select: { customerId: true },
          });
        }
      }

      if (!link) return res.status(500).json({ error: 'Failed to initialize customer profile' });
      const payload = await buildCustomerPayload(prisma, link.customerId);
      return res.json(payload);
    } catch (err) {
      console.error('BE-23 identify error:', err);
      return res.status(500).json({ error: 'Failed to identify customer' });
    }
  });

  // BE-23: Link verified Google account or WhatsApp OTP (merges safely on verified identity)
  router.post('/api/customers/:customerId/link', async (req: Request, res: Response) => {
    try {
      const customerId = String(req.params.customerId);
      const method = String(req.body?.method || '').trim().toLowerCase();

      const current = await prisma.customer.findUnique({
        where: { id: customerId },
        include: { consents: true },
      });
      if (!current) return res.status(404).json({ error: 'Customer not found' });

      if (method === 'google') {
        const idToken = String(req.body?.idToken || '').trim();
        if (!idToken) return res.status(400).json({ error: 'Google idToken is required' });

        const verified = await verifyGoogleIdToken(idToken);
        if (!verified) return res.status(401).json({ error: 'Invalid or expired Google token' });

        const existing = await prisma.customer.findUnique({
          where: { vendorId_googleEmail: { vendorId: current.vendorId, googleEmail: verified.email } },
          select: { id: true, name: true },
        });

        if (existing && existing.id !== current.id) {
          await prisma.$transaction(async (tx) => {
            await tx.customerDevice.updateMany({
              where: { customerId: current.id },
              data: { customerId: existing.id },
            });
            for (const c of current.consents) {
              await tx.customerConsent.upsert({
                where: { customerId_purpose: { customerId: existing.id, purpose: c.purpose } },
                create: {
                  customerId: existing.id,
                  purpose: c.purpose,
                  granted: c.granted,
                  noticeVersion: c.noticeVersion,
                },
                update: {},
              });
            }
            if (!existing.name && (current.name || verified.name)) {
              await tx.customer.update({
                where: { id: existing.id },
                data: { name: current.name || verified.name },
              });
            }
            await tx.customer.delete({ where: { id: current.id } });
          });
          return res.json({ ok: true, merged: true });
        }

        await prisma.customer.update({
          where: { id: current.id },
          data: {
            googleEmail: verified.email,
            googleSub: verified.sub,
            ...(!current.name && verified.name ? { name: verified.name } : {}),
          },
        });
        return res.json({ ok: true, merged: false });
      }

      if (method === 'whatsapp') {
        const phone = normalizeIndianPhone(req.body?.phone);
        if (!phone) return res.status(400).json({ error: 'Enter a valid 10-digit Indian mobile number' });

        const otpInput = req.body?.otp !== undefined ? String(req.body.otp).trim() : '';

        // Step 1: Issue OTP
        if (!otpInput) {
          const recent = await prisma.customerOtp.findFirst({
            where: {
              customerId: current.id,
              createdAt: { gte: new Date(Date.now() - 30_000) },
            },
            select: { id: true },
          });
          if (recent) {
            return res.status(429).json({ error: 'Please wait 30 seconds before requesting another OTP' });
          }

          const code = String(crypto.randomInt(100000, 1000000));
          const expiresAt = new Date(Date.now() + 10 * 60_000);

          await prisma.$transaction(async (tx) => {
            await tx.customerOtp.deleteMany({ where: { customerId: current.id } });
            await tx.customerOtp.create({
              data: {
                customerId: current.id,
                phone,
                codeHash: hashOtp(phone, code),
                expiresAt,
              },
            });
          });

          const delivery = await sendWhatsappOtp(phone, code);
          if (!delivery.sent) {
            return res.status(503).json({ error: delivery.error || 'OTP delivery unavailable' });
          }
          return res.json({ ok: true, sent: true });
        }

        // Step 2: Verify OTP
        if (!/^\d{6}$/.test(otpInput)) {
          return res.status(400).json({ error: 'Enter the 6-digit OTP' });
        }

        const record = await prisma.customerOtp.findFirst({
          where: { customerId: current.id, phone },
          orderBy: { createdAt: 'desc' },
        });
        if (!record) return res.status(400).json({ error: 'No active OTP found — request a new one' });
        if (record.expiresAt.getTime() < Date.now()) {
          return res.status(400).json({ error: 'OTP expired — request a new one' });
        }
        if (record.attempts >= 5) {
          return res.status(429).json({ error: 'Too many wrong attempts — request a new OTP' });
        }

        const expected = hashOtp(phone, otpInput);
        if (!safeEqualHex(record.codeHash, expected)) {
          await prisma.customerOtp.update({
            where: { id: record.id },
            data: { attempts: { increment: 1 } },
          });
          return res.status(400).json({ error: 'Incorrect OTP' });
        }

        const existing = await prisma.customer.findUnique({
          where: { vendorId_phone: { vendorId: current.vendorId, phone } },
          select: { id: true, name: true, phoneVerified: true },
        });

        await prisma.$transaction(async (tx) => {
          await tx.customerOtp.deleteMany({ where: { customerId: current.id } });

          if (existing && existing.id !== current.id && existing.phoneVerified) {
            await tx.customerDevice.updateMany({
              where: { customerId: current.id },
              data: { customerId: existing.id },
            });
            for (const c of current.consents) {
              await tx.customerConsent.upsert({
                where: { customerId_purpose: { customerId: existing.id, purpose: c.purpose } },
                create: {
                  customerId: existing.id,
                  purpose: c.purpose,
                  granted: c.granted,
                  noticeVersion: c.noticeVersion,
                },
                update: {},
              });
            }
            if (!existing.name && current.name) {
              await tx.customer.update({ where: { id: existing.id }, data: { name: current.name } });
            }
            await tx.customer.delete({ where: { id: current.id } });
          } else {
            await tx.customer.update({
              where: { id: current.id },
              data: { phone, phoneVerified: true },
            });
          }
        });

        return res.json({ ok: true, verified: true });
      }

      return res.status(400).json({ error: 'Unsupported link method' });
    } catch (err) {
      console.error('BE-23 link error:', err);
      return res.status(500).json({ error: 'Failed to link customer identity' });
    }
  });

  // BE-23: Save optional name & vegOnly preference
  router.put('/api/customers/:customerId/profile', async (req: Request, res: Response) => {
    try {
      const customerId = String(req.params.customerId);
      const data: { name?: string; vegOnly?: boolean } = {};

      if (typeof req.body?.name === 'string') {
        const clean = req.body.name.trim().slice(0, 80);
        if (clean) data.name = clean;
      }
      if (typeof req.body?.vegOnly === 'boolean') {
        data.vegOnly = req.body.vegOnly;
      }
      if (Object.keys(data).length === 0) {
        return res.status(400).json({ error: 'Nothing to update' });
      }

      const updated = await prisma.customer.updateMany({
        where: { id: customerId },
        data,
      });
      if (updated.count === 0) return res.status(404).json({ error: 'Customer not found' });
      return res.json({ ok: true });
    } catch (err) {
      console.error('BE-23 profile error:', err);
      return res.status(500).json({ error: 'Failed to save profile' });
    }
  });

  // BE-23: Granular per-purpose DPDP consent
  router.put('/api/customers/:customerId/consents', async (req: Request, res: Response) => {
    try {
      const customerId = String(req.params.customerId);
      const purpose = String(req.body?.purpose || '').trim();
      const granted = req.body?.granted;
      const noticeVersion = String(req.body?.noticeVersion || 'v1').trim().slice(0, 24) || 'v1';

      if (!VALID_PURPOSES.has(purpose) || typeof granted !== 'boolean') {
        return res.status(400).json({ error: 'Valid purpose and boolean granted are required' });
      }

      const exists = await prisma.customer.findUnique({
        where: { id: customerId },
        select: { id: true },
      });
      if (!exists) return res.status(404).json({ error: 'Customer not found' });

      await prisma.customerConsent.upsert({
        where: { customerId_purpose: { customerId, purpose } },
        create: { customerId, purpose, granted, noticeVersion },
        update: { granted, noticeVersion },
      });
      return res.json({ ok: true });
    } catch (err) {
      console.error('BE-23 consents error:', err);
      return res.status(500).json({ error: 'Failed to save consent' });
    }
  });

  // BE-23: DPDP delete-my-data (cascades devices, consents, OTPs)
  router.delete('/api/customers/:customerId', async (req: Request, res: Response) => {
    try {
      const customerId = String(req.params.customerId);
      await prisma.customer.deleteMany({ where: { id: customerId } });
      return res.json({ ok: true, deleted: true });
    } catch (err) {
      console.error('BE-23 delete error:', err);
      return res.status(500).json({ error: 'Failed to delete customer data' });
    }
  });

  return router;
}