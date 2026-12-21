import crypto from 'crypto';
import { Prisma, PrismaClient } from '@prisma/client';
import { getVendorRazorpayContext } from './razorpayClient';

export interface DeductibleCartItem {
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

export interface RazorpayPaymentSnapshot {
  id: string;
  order_id?: string;
  amount: number;
  currency?: string;
  status?: string;
  fee?: number;
  tax?: number;
}

export function verifyRazorpayWebhookSignature(
  rawBody: Buffer,
  signature: string | undefined,
  secret: string
): boolean {
  if (!signature || !secret) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const sigBuf = Buffer.from(signature, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  return sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);
}

export function createRazorpayReconciler(
  prisma: PrismaClient,
  deps: {
    allocateDailyToken: (tx: Prisma.TransactionClient, vendorId: string) => Promise<number>;
    allocateFyBillNo: (tx: Prisma.TransactionClient, vendorId: string) => Promise<string>;
    deductInventoryAndAuto86: (
      tx: Prisma.TransactionClient,
      vendorId: string,
      items: DeductibleCartItem[]
    ) => Promise<unknown>;
  }
) {
  const lastPolledMap = new Map<string, number>();
  let sweepInFlight = false;

  async function confirmRazorpayPayment(orderId: string, payment: RazorpayPaymentSnapshot) {
    return prisma.$transaction(async (tx) => {
      const existing = await tx.order.findUnique({
        where: { id: orderId },
        include: { items: true },
      });

      if (!existing) {
        throw Object.assign(new Error('Order not found'), { statusCode: 404 });
      }
      if (existing.paymentStatus === 'PAID') {
        return { order: existing, alreadyPaid: true };
      }

      const expectedPaise = Math.round(Number(existing.total) * 100);
      if (
        (payment.order_id && existing.razorpayOrderId && payment.order_id !== existing.razorpayOrderId) ||
        Number(payment.amount) !== expectedPaise ||
        String(payment.currency || 'INR').toUpperCase() !== 'INR' ||
        String(payment.status || '').toLowerCase() !== 'captured'
      ) {
        throw Object.assign(
          new Error('Razorpay payment is not captured or does not match order total'),
          { statusCode: 400 }
        );
      }

      // Atomic row-level gate: guarantees exactly-once token + stock deduction
      const gate = await tx.order.updateMany({
        where: {
          id: orderId,
          paymentStatus: { not: 'PAID' },
        },
        data: {
          paymentStatus: 'PAID',
          kitchenStatus: 'pending',
          status: 'received',
          razorpayPaymentId: String(payment.id),
          gatewayFeePaise: Math.max(0, Math.round(Number(payment.fee || 0))),
          gatewayTaxPaise: Math.max(0, Math.round(Number(payment.tax || 0))),
        },
      });

      if (gate.count !== 1) {
        const already = await tx.order.findUnique({
          where: { id: orderId },
          include: { items: true },
        });
        return { order: already!, alreadyPaid: true };
      }

      const nextToken = await deps.allocateDailyToken(tx, existing.vendorId);
   const nextBillNo = existing.billNo || (await deps.allocateFyBillNo(tx, existing.vendorId));
   const updatedOrder = await tx.order.update({
     where: { id: orderId },
     data: { token: nextToken, billNo: nextBillNo },
     include: { items: true },
   });

      // Best-effort promo counter increment (never fail an already-captured payment)
      if (existing.promoCode) {
        await tx.promo.updateMany({
          where: { vendorId: existing.vendorId, code: existing.promoCode },
          data: { currentUses: { increment: 1 } },
        });
      }

      // Reconstruct recipe linkages from menuItemId (fallback: case-insensitive name)
      const menuIds = existing.items
        .map((i) => i.menuItemId)
        .filter((x): x is string => Boolean(x));
      const names = existing.items.filter((i) => !i.menuItemId).map((i) => i.name);

      if (menuIds.length > 0 || names.length > 0) {
        const menuRows = await tx.menuItem.findMany({
          where: {
            vendorId: existing.vendorId,
            OR: [
              ...(menuIds.length ? [{ id: { in: menuIds } }] : []),
              ...(names.length ? [{ name: { in: names, mode: 'insensitive' as const } }] : []),
            ],
          },
          include: {
            recipes: { include: { inventoryItem: true } },
          },
        });

        const deductibleItems: DeductibleCartItem[] = [];
        for (const line of existing.items) {
          const match = line.menuItemId
            ? menuRows.find((m) => m.id === line.menuItemId)
            : menuRows.find((m) => m.name.toLowerCase() === line.name.toLowerCase());
          if (!match) continue;
          deductibleItems.push({
            menuItemId: match.id,
            name: match.name,
            category: match.category,
            price: Number(match.price),
            qty: line.qty,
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

        if (deductibleItems.length > 0) {
          await deps.deductInventoryAndAuto86(tx, existing.vendorId, deductibleItems);
        }
      }

      return { order: updatedOrder, alreadyPaid: false };
    });
  }

  async function markPaymentFailed(orderId: string) {
    await prisma.order.updateMany({
      where: {
        id: orderId,
        paymentStatus: 'PENDING',
        kitchenStatus: 'awaiting_payment',
      },
      data: {
        paymentStatus: 'FAILED',
        kitchenStatus: 'expired',
        status: 'expired',
      },
    });
  }

  async function reconcilePendingRazorpayOrder(orderId: string, force = false) {
    const now = Date.now();
    const lastPolled = lastPolledMap.get(orderId) || 0;
    if (!force && now - lastPolled < 15000) return;
    lastPolledMap.set(orderId, now);

    // Keep in-memory throttle map bounded
    if (lastPolledMap.size > 500) {
      const cutoff = now - 60000;
      for (const [k, ts] of lastPolledMap.entries()) {
        if (ts < cutoff) lastPolledMap.delete(k);
      }
    }

    const order = await prisma.order.findUnique({
      where: { id: orderId },
      select: {
        id: true,
        vendorId: true,
        paymentMode: true,
        paymentStatus: true,
        razorpayOrderId: true,
        createdAt: true,
        paymentExpiresAt: true,
      },
    });

    if (
      !order ||
      order.paymentMode !== 'RAZORPAY' ||
      order.paymentStatus !== 'PENDING' ||
      !order.razorpayOrderId
    ) {
      return;
    }

    // Give browser fast-path 15s before hitting Razorpay API on status poll
    if (!force && now - order.createdAt.getTime() < 15000) return;

    const ctx = await getVendorRazorpayContext(prisma, order.vendorId);
    if (!ctx) return;

    try {
      const paymentList: any = await ctx.client.orders.fetchPayments(order.razorpayOrderId);
      const items: RazorpayPaymentSnapshot[] = Array.isArray(paymentList?.items)
        ? paymentList.items
        : [];
      const captured = items.find((p) => String(p.status || '').toLowerCase() === 'captured');

      if (captured) {
        await confirmRazorpayPayment(order.id, captured);
        return;
      }

      if (order.paymentExpiresAt && now > order.paymentExpiresAt.getTime()) {
        await markPaymentFailed(order.id);
      }
    } catch (err: any) {
      console.warn(`Razorpay reconcile failed for order ${orderId}:`, err?.message || err);
    }
  }

  async function sweepExpiredRazorpayOrders() {
    if (sweepInFlight) return;
    sweepInFlight = true;
    try {
      const stale = await prisma.order.findMany({
        where: {
          paymentMode: 'RAZORPAY',
          paymentStatus: 'PENDING',
          paymentExpiresAt: { lte: new Date() },
        },
        select: { id: true },
        take: 25,
      });

      for (const row of stale) {
        await reconcilePendingRazorpayOrder(row.id, true);
      }
    } catch (err: any) {
      console.warn('Razorpay expiry sweep error:', err?.message || err);
    } finally {
      sweepInFlight = false;
    }
  }

  return {
    confirmRazorpayPayment,
    markPaymentFailed,
    reconcilePendingRazorpayOrder,
    sweepExpiredRazorpayOrders,
  };
}