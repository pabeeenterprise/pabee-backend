import { Prisma, PrismaClient } from '@prisma/client';

// Indian Financial Year key in IST (Apr 1 – Mar 31), e.g., Dec 2026 -> "2627"
export function getIstFyKey(date = new Date()): string {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
  }).formatToParts(date);
  const year = Number(parts.find((p) => p.type === 'year')?.value || date.getFullYear());
  const month = Number(parts.find((p) => p.type === 'month')?.value || date.getMonth() + 1);
  const startYear = month >= 4 ? year : year - 1;
  return `${String(startYear).slice(2)}${String(startYear + 1).slice(2)}`;
}

// BE-12: Atomic consecutive FY bill number per vendor (max 16 chars per GST Rule 46(b))
export async function allocateFyBillNo(
  tx: Prisma.TransactionClient,
  vendorId: string,
  prefix = ''
): Promise<string> {
  const fyKey = getIstFyKey();
  const rows = await tx.$queryRaw<Array<{ lastBillSeq: number }>>`
    INSERT INTO "VendorFyBillCounter" ("vendorId", "fyKey", "lastBillSeq")
    VALUES (${vendorId}, ${fyKey}, 1)
    ON CONFLICT ("vendorId", "fyKey")
    DO UPDATE SET "lastBillSeq" = "VendorFyBillCounter"."lastBillSeq" + 1
    RETURNING "lastBillSeq"
  `;
  const seq = Number(rows[0].lastBillSeq);
  const cleanPrefix = prefix.replace(/[^A-Za-z0-9-]/g, '').slice(0, 4).toUpperCase();
  const body = `${fyKey}/${String(seq).padStart(5, '0')}`;
  return `${cleanPrefix}${body}`.slice(0, 16);
}

// BE-4: Weak PIN rejection (matches FinalX PinLock.tsx) + brute-force rate limiter
export function isWeakPin(pin: string): boolean {
  return /^(\d)\1{3}$/.test(pin) || pin === '1234';
}

const PIN_WINDOW_MS = 15 * 60 * 1000;
const PIN_MAX_FAILS = 5;
const pinAttempts = new Map<string, { fails: number; windowStart: number; lockedUntil: number }>();

export function checkPinRateLimit(key: string): { blocked: boolean; retryAfterSec: number } {
  const now = Date.now();
  const rec = pinAttempts.get(key);
  if (!rec) return { blocked: false, retryAfterSec: 0 };
  if (rec.lockedUntil > now) {
    return { blocked: true, retryAfterSec: Math.ceil((rec.lockedUntil - now) / 1000) };
  }
  if (now - rec.windowStart > PIN_WINDOW_MS) {
    pinAttempts.delete(key);
  }
  return { blocked: false, retryAfterSec: 0 };
}

export function recordPinFailure(key: string): { locked: boolean; remaining: number; retryAfterSec: number } {
  const now = Date.now();
  let rec = pinAttempts.get(key);
  if (!rec || now - rec.windowStart > PIN_WINDOW_MS) {
    rec = { fails: 0, windowStart: now, lockedUntil: 0 };
  }
  rec.fails += 1;
  if (rec.fails >= PIN_MAX_FAILS) {
    rec.lockedUntil = now + PIN_WINDOW_MS;
    pinAttempts.set(key, rec);
    return { locked: true, remaining: 0, retryAfterSec: Math.ceil(PIN_WINDOW_MS / 1000) };
  }
  pinAttempts.set(key, rec);
  return { locked: false, remaining: PIN_MAX_FAILS - rec.fails, retryAfterSec: 0 };
}

export function clearPinFailures(key: string): void {
  pinAttempts.delete(key);
}

// Shared immutable audit logger for BE-2 (EXPENSE_DELETE) and BE-5 (UNDO_PAID / PAYMENT_STATUS)
export async function logVendorAction(
  db: Pick<PrismaClient, 'actionLog'>,
  entry: {
    vendorId: string;
    type: string;
    actorId?: string | null;
    staffId?: string | null;
    staffName?: string | null;
    orderId?: string | null;
    amount?: number | null;
    text?: string | null;
    meta?: Prisma.InputJsonValue;
  }
) {
  await db.actionLog.create({
    data: {
      vendorId: entry.vendorId,
      type: entry.type,
      actorId: entry.actorId ?? null,
      staffId: entry.staffId ?? null,
      staffName: entry.staffName ?? null,
      orderId: entry.orderId ?? null,
      amount: entry.amount ?? null,
      text: entry.text ?? null,
      ...(entry.meta !== undefined ? { meta: entry.meta } : {}),
    },
  });
}