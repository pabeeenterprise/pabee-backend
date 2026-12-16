import Razorpay from 'razorpay';
import { PrismaClient } from '@prisma/client';
import { decrypt } from './encryption';

function safeDecryptString(value: string | null | undefined): string {
  if (!value) return '';
  try {
    return decrypt(value);
  } catch {
    return value;
  }
}

export interface VendorRazorpayContext {
  keyId: string;
  keySecret: string;
  webhookSecret: string | null;
  client: Razorpay;
}

export async function getVendorRazorpayContext(
  prisma: PrismaClient,
  vendorId: string
): Promise<VendorRazorpayContext | null> {
  const cfg = await prisma.paymentData.findUnique({ where: { vendorId } });
  if (!cfg || !cfg.isActive || cfg.paymentType !== 'RAZORPAY') {
    return null;
  }

  // Future Razorpay Technology Partner OAuth branch plugs in here
  if (!cfg.razorpayKeyId || !cfg.razorpayKeySecret) {
    return null;
  }

  const keySecret = safeDecryptString(cfg.razorpayKeySecret);
  if (!keySecret) return null;

  const webhookSecret = cfg.razorpayWebhookSecret
    ? safeDecryptString(cfg.razorpayWebhookSecret) || null
    : null;

  return {
    keyId: cfg.razorpayKeyId,
    keySecret,
    webhookSecret,
    client: new Razorpay({
      key_id: cfg.razorpayKeyId,
      key_secret: keySecret,
    }),
  };
}