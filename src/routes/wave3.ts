import crypto from 'crypto';
import { Router, type Request, type Response, type RequestHandler } from 'express';
import type { PrismaClient } from '@prisma/client';

type AuthedReq = Request & { vendorId?: string };

interface BulkMenuItemInput {
  name?: string;
  price?: number;
  category?: string;
  prep?: string;
  veg?: boolean;
  description?: string;
  emoji?: string;
  station?: string;
  aliases?: string;
  updatePrice?: boolean;
}

interface AddonPairInput {
  triggerItemId?: string;
  suggestItemId?: string;
  message?: string;
  active?: boolean;
}

interface PrepComponentInput {
  id?: string;
  name?: string;
  unit?: string;
  station?: string;
  batchSize?: number;
  holdMin?: number;
}

const VALID_STATIONS = new Set(['fryer', 'tawa', 'chai']);
const VALID_COMP_STATIONS = new Set(['fryer', 'tawa', 'chai', 'none']);

export function createWave3Router(prisma: PrismaClient, ownerGuards: RequestHandler[]) {
  const router = Router();

  // BE-22: Bulk menu import from photo/PDF OCR (idempotent by dish name)
  router.post('/api/vendors/:vendorId/menu/bulk', ...ownerGuards, async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const { importId, items } = (req.body || {}) as { importId?: string; items?: BulkMenuItemInput[] };

      if (!Array.isArray(items) || items.length === 0) {
        return res.status(400).json({ error: 'items array is required' });
      }
      if (items.length > 300) {
        return res.status(400).json({ error: 'Maximum 300 items per bulk import' });
      }

      const existing = await prisma.menuItem.findMany({
        where: { vendorId },
        select: { id: true, name: true, price: true },
      });
      const byName = new Map(existing.map((e) => [e.name.trim().toLowerCase(), e]));

      let created = 0;
      let updated = 0;
      let skipped = 0;

      await prisma.$transaction(async (tx) => {
        for (const raw of items) {
          const name = String(raw?.name || '').trim().slice(0, 120);
          const price = Number(raw?.price);
          if (!name || !Number.isFinite(price) || price <= 0 || price > 100000) {
            skipped += 1;
            continue;
          }

          const stationVal =
            raw.station && VALID_COMP_STATIONS.has(String(raw.station).toLowerCase())
              ? String(raw.station).toLowerCase()
              : null;

          const key = name.toLowerCase();
          const hit = byName.get(key);
          if (hit) {
            if (raw.updatePrice && hit.price !== price) {
              await tx.menuItem.update({
                where: { id: hit.id },
                data: {
                  price,
                  ...(raw.category ? { category: String(raw.category).trim().slice(0, 60) } : {}),
                  ...(typeof raw.veg === 'boolean' ? { veg: raw.veg } : {}),
                  ...(stationVal ? { station: stationVal } : {}),
                },
              });
              updated += 1;
            } else {
              skipped += 1;
            }
            continue;
          }

          const row = await tx.menuItem.create({
            data: {
              vendorId,
              name,
              price,
              category: String(raw.category || 'General').trim().slice(0, 60) || 'General',
              prep: String(raw.prep || '5 mins').trim().slice(0, 40) || '5 mins',
              veg: raw.veg !== false,
              available: true,
              description: raw.description ? String(raw.description).trim().slice(0, 240) : null,
              emoji: raw.emoji ? String(raw.emoji).trim().slice(0, 16) : null,
              station: stationVal,
              aliases: raw.aliases ? String(raw.aliases).trim().slice(0, 200) : null,
            },
          });
          byName.set(key, { id: row.id, name: row.name, price: row.price });
          created += 1;
        }
      });

      return res.json({ ok: true, importId: importId || null, created, updated, skipped });
    } catch (err) {
      console.error('BE-22 menu/bulk error:', err);
      return res.status(500).json({ error: 'Failed to import menu items' });
    }
  });

  // BE-18: Read owner add-on pairs (PUBLIC — used by customer Checkout & CounterPOS)
  router.get('/api/vendors/:vendorId/addon-pairs', async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const pairs = await prisma.addonPair.findMany({
        where: { vendorId },
        orderBy: { createdAt: 'asc' },
        select: { id: true, triggerItemId: true, suggestItemId: true, message: true, active: true },
      });
      return res.json({ pairs });
    } catch (err) {
      console.error('BE-18 get addon-pairs error:', err);
      return res.status(500).json({ error: 'Failed to load add-on pairs' });
    }
  });

  // BE-18: Save owner add-on pairs (OWNER ONLY)
  router.put('/api/vendors/:vendorId/addon-pairs', ...ownerGuards, async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const { pairs } = (req.body || {}) as { pairs?: AddonPairInput[] };

      if (!Array.isArray(pairs)) {
        return res.status(400).json({ error: 'pairs array is required' });
      }

      const seen = new Set<string>();
      const clean: Array<{
        vendorId: string;
        triggerItemId: string;
        suggestItemId: string;
        message: string | null;
        active: boolean;
      }> = [];

      for (const p of pairs.slice(0, 50)) {
        const triggerItemId = String(p?.triggerItemId || '').trim();
        const suggestItemId = String(p?.suggestItemId || '').trim();
        if (!triggerItemId || !suggestItemId || triggerItemId === suggestItemId) continue;
        const k = `${triggerItemId}::${suggestItemId}`;
        if (seen.has(k)) continue;
        seen.add(k);
        clean.push({
          vendorId,
          triggerItemId,
          suggestItemId,
          message: p.message ? String(p.message).trim().slice(0, 140) : null,
          active: p.active !== false,
        });
      }

      await prisma.$transaction(async (tx) => {
        await tx.addonPair.deleteMany({ where: { vendorId } });
        if (clean.length > 0) {
          await tx.addonPair.createMany({ data: clean });
        }
      });

      const saved = await prisma.addonPair.findMany({
        where: { vendorId },
        orderBy: { createdAt: 'asc' },
        select: { id: true, triggerItemId: true, suggestItemId: true, message: true, active: true },
      });
      return res.json({ ok: true, pairs: saved });
    } catch (err) {
      console.error('BE-18 put addon-pairs error:', err);
      return res.status(500).json({ error: 'Failed to save add-on pairs' });
    }
  });

  // BE-18: Learned co-occurrence suggestions from last 30 days of orders (PUBLIC)
  router.get('/api/vendors/:vendorId/addon-suggestions', async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);

      const [menu, orders] = await Promise.all([
        prisma.menuItem.findMany({
          where: { vendorId },
          select: { id: true, name: true },
        }),
        prisma.order.findMany({
          where: { vendorId, createdAt: { gte: since }, status: { not: 'cancelled' } },
          orderBy: { createdAt: 'desc' },
          take: 1000,
          select: { items: { select: { name: true } } },
        }),
      ]);

      const nameToId = new Map(menu.map((m) => [m.name.trim().toLowerCase(), m.id]));
      const itemCount = new Map<string, number>();
      const pairCount = new Map<string, number>();
      let totalOrders = 0;

      for (const o of orders) {
        const ids = Array.from(
          new Set(
            o.items
              .map((it) => nameToId.get(it.name.trim().toLowerCase()))
              .filter((id): id is string => Boolean(id)),
          ),
        );
        if (ids.length === 0) continue;
        totalOrders += 1;
        for (const id of ids) itemCount.set(id, (itemCount.get(id) || 0) + 1);
        for (let i = 0; i < ids.length; i++) {
          for (let j = 0; j < ids.length; j++) {
            if (i === j) continue;
            const k = `${ids[i]}::${ids[j]}`;
            pairCount.set(k, (pairCount.get(k) || 0) + 1);
          }
        }
      }

      const suggestions: Array<{ triggerItemId: string; suggestItemId: string; support: number; lift: number }> = [];
      if (totalOrders > 0) {
        for (const [k, support] of pairCount.entries()) {
          if (support < 5) continue;
          const [triggerItemId, suggestItemId] = k.split('::');
          const cA = itemCount.get(triggerItemId) || 1;
          const cB = itemCount.get(suggestItemId) || 1;
          const lift = Number(((support * totalOrders) / (cA * cB)).toFixed(2));
          if (lift > 1.1) {
            suggestions.push({ triggerItemId, suggestItemId, support, lift });
          }
        }
      }

      suggestions.sort((a, b) => b.lift - a.lift || b.support - a.support);
      return res.json({ suggestions: suggestions.slice(0, 30) });
    } catch (err) {
      console.error('BE-18 addon-suggestions error:', err);
      return res.status(500).json({ error: 'Failed to compute add-on suggestions' });
    }
  });

  // BE-19: Read prep components for cook-right forecast & day-close leftovers
  router.get('/api/vendors/:vendorId/prep-components', ...ownerGuards, async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const components = await prisma.prepComponent.findMany({
        where: { vendorId },
        orderBy: { createdAt: 'asc' },
        select: { id: true, name: true, unit: true, station: true, batchSize: true, holdMin: true },
      });
      return res.json({ components });
    } catch (err) {
      console.error('BE-19 get prep-components error:', err);
      return res.status(500).json({ error: 'Failed to load prep components' });
    }
  });

  // BE-19: Save prep components
  router.put('/api/vendors/:vendorId/prep-components', ...ownerGuards, async (req: Request, res: Response) => {
    try {
      const vendorId = String(req.params.vendorId);
      const { components } = (req.body || {}) as { components?: PrepComponentInput[] };

      if (!Array.isArray(components)) {
        return res.status(400).json({ error: 'components array is required' });
      }

      const clean = components
        .slice(0, 100)
        .map((c) => {
          const name = String(c?.name || '').trim().slice(0, 80);
          if (!name) return null;
          const rawStation = String(c?.station || 'fryer').trim().toLowerCase();
          const station = VALID_COMP_STATIONS.has(rawStation) ? rawStation : 'fryer';
          const batchSize = Math.max(1, Math.min(1000, Math.round(Number(c?.batchSize) || 10)));
          const holdMin = Math.max(10, Math.min(720, Math.round(Number(c?.holdMin) || 90)));
          const id = c?.id && String(c.id).trim() ? String(c.id).trim().slice(0, 64) : crypto.randomUUID();
          return {
            id,
            vendorId,
            name,
            unit: String(c?.unit || 'pcs').trim().slice(0, 24) || 'pcs',
            station,
            batchSize,
            holdMin,
          };
        })
        .filter((x): x is NonNullable<typeof x> => Boolean(x));

      await prisma.$transaction(async (tx) => {
        await tx.prepComponent.deleteMany({ where: { vendorId } });
        if (clean.length > 0) {
          await tx.prepComponent.createMany({ data: clean });
        }
      });

      const saved = await prisma.prepComponent.findMany({
        where: { vendorId },
        orderBy: { createdAt: 'asc' },
        select: { id: true, name: true, unit: true, station: true, batchSize: true, holdMin: true },
      });
      return res.json({ ok: true, components: saved });
    } catch (err) {
      console.error('BE-19 put prep-components error:', err);
      return res.status(500).json({ error: 'Failed to save prep components' });
    }
  });

  // BE-21: Mark a kitchen station done/pending on an order
  router.patch('/api/orders/:orderId/station-status', ...ownerGuards, async (req: AuthedReq, res: Response) => {
    try {
      const orderId = String(req.params.orderId);
      const vendorId = req.vendorId;
      if (!vendorId) return res.status(403).json({ error: 'Vendor ownership required' });

      const station = String(req.body?.station || '').trim().toLowerCase();
      const status = String(req.body?.status || 'done').trim().toLowerCase();

      if (!VALID_STATIONS.has(station)) {
        return res.status(400).json({ error: 'Invalid station (expected fryer, tawa, or chai)' });
      }
      if (status !== 'done' && status !== 'pending') {
        return res.status(400).json({ error: 'Invalid status (expected done or pending)' });
      }

      const existing = await prisma.order.findFirst({
        where: { id: orderId, vendorId },
        select: { id: true, stationStatus: true },
      });
      if (!existing) {
        return res.status(404).json({ error: 'Order not found' });
      }

      const current: Record<string, string> =
        existing.stationStatus &&
        typeof existing.stationStatus === 'object' &&
        !Array.isArray(existing.stationStatus)
          ? Object.fromEntries(
              Object.entries(existing.stationStatus as Record<string, unknown>).map(([k, v]) => [k, String(v)]),
            )
          : {};

      const nextStatus: Record<string, string> = { ...current, [station]: status };

      await prisma.order.update({
        where: { id: existing.id },
        data: { stationStatus: nextStatus },
      });

      return res.json({ ok: true, id: existing.id, stationStatus: nextStatus });
    } catch (err) {
      console.error('BE-21 station-status error:', err);
      return res.status(500).json({ error: 'Failed to update station status' });
    }
  });

  return router;
}