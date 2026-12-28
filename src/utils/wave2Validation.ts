// BE-9: Server-side mirrors of FinalX validation rules + BE-26 email helper

export function isValidUpiId(val: string): boolean {
    return /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$/.test(val.trim());
  }
  
  export function isValidRazorpayKeyId(val: string): boolean {
    return /^rzp_(test|live)_[A-Za-z0-9]{14,}$/.test(val.trim());
  }
  
  export function isValidGstin(val: string): boolean {
    const clean = val.trim().toUpperCase();
    if (!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(clean)) return false;
    const stateCode = Number(clean.slice(0, 2));
    if (!((stateCode >= 1 && stateCode <= 38) || stateCode === 97)) return false;
    const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    let sum = 0;
    for (let i = 0; i < 14; i++) {
      const prod = chars.indexOf(clean[i]) * (i % 2 === 0 ? 1 : 2);
      sum += Math.floor(prod / 36) + (prod % 36);
    }
    return chars[(36 - (sum % 36)) % 36] === clean[14];
  }
  
  export function isValidFssai(val: string): boolean {
    return /^[0-9]{14}$/.test(val.trim());
  }
  
  export function isValidHexColor(val: string): boolean {
    return /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(val.trim());
  }
  
  export function normalizeIndianMobile(val: string): string | null {
    let digits = String(val || '').replace(/\D/g, '');
    if (digits.length === 12 && digits.startsWith('91')) digits = digits.slice(2);
    else if (digits.length === 11 && digits.startsWith('0')) digits = digits.slice(1);
    if (!/^[6-9][0-9]{9}$/.test(digits)) return null;
    if (/^(\d)\1{9}$/.test(digits) || digits === '9876543210') return null;
    return digits;
  }
  
  export interface PrinterSettingsPayload {
    paperWidth: '58mm' | '80mm';
    storeName: string;
    storeAddress: string;
    storePhone: string;
    gstin: string;
    fssai: string;
    footerText: string;
    showBrandFooter: boolean;
    billTheme: 'poster' | 'boxed' | 'compact';
    tagline: string;
    taxMode: 'none' | 'gst_5_incl';
    billPrefix: string;
    sacStateLine: string;
    showSawtooth: boolean;
    showTokenBox: boolean;
    showVegMarks: boolean;
    showAmountInWords: boolean;
    gstScheme: 'regular' | 'composition';
  }
  
  export function sanitizePrinterSettings(raw: Record<string, any>): {
    ok: true;
    settings: PrinterSettingsPayload;
  } | { ok: false; error: string } {
    const gstin = String(raw.gstin || '').trim().toUpperCase().replace(/[^0-9A-Z]/g, '');
    if (gstin && !isValidGstin(gstin)) {
      return { ok: false, error: 'Invalid GSTIN (must be 15 characters with a valid checksum)' };
    }
  
    const fssai = String(raw.fssai || '').trim().replace(/\D/g, '');
    if (fssai && !isValidFssai(fssai)) {
      return { ok: false, error: 'FSSAI number must be exactly 14 digits' };
    }
  
    const gstScheme = raw.gstScheme === 'composition' ? 'composition' : 'regular';
    const rawTaxMode = raw.taxMode === 'gst_5_incl' ? 'gst_5_incl' : 'none';
    // Enforce legal rule: GST lines stay off without a valid GSTIN or under composition scheme
    const taxMode: 'none' | 'gst_5_incl' = gstin && gstScheme === 'regular' ? rawTaxMode : 'none';
  
    const paperWidth = raw.paperWidth === '80mm' ? '80mm' : '58mm';
    const billTheme =
      raw.billTheme === 'boxed' || raw.billTheme === 'compact' ? raw.billTheme : 'poster';
  
    return {
      ok: true,
      settings: {
        paperWidth,
        storeName: String(raw.storeName || '').trim().slice(0, 80),
        storeAddress: String(raw.storeAddress || '').trim().slice(0, 180),
        storePhone: String(raw.storePhone || '').trim().slice(0, 24),
        gstin,
        fssai,
        footerText: String(raw.footerText || '').trim().slice(0, 120),
        showBrandFooter: raw.showBrandFooter !== false,
        billTheme,
        tagline: String(raw.tagline || '').trim().slice(0, 80),
        taxMode,
        billPrefix: String(raw.billPrefix || '').trim().replace(/[^A-Za-z0-9-]/g, '').slice(0, 6).toUpperCase(),
        sacStateLine: String(raw.sacStateLine || '').trim().slice(0, 80),
        showSawtooth: raw.showSawtooth !== false,
        showTokenBox: raw.showTokenBox !== false,
        showVegMarks: raw.showVegMarks !== false,
        showAmountInWords: raw.showAmountInWords !== false,
        gstScheme,
      },
    };
  }
  
  // BE-26: Send 6-digit Owner PIN reset email via Resend HTTP API (zero extra npm deps)
  export async function sendPinResetEmail(toEmail: string, code: string, storeName: string): Promise<void> {
    const apiKey = process.env.RESEND_API_KEY?.trim();
    const from = (process.env.EMAIL_FROM || 'OrderUstaad <no-reply@orderustaad.com>').trim();
  
    if (!apiKey) {
      throw Object.assign(
        new Error('Email delivery is not configured on the server yet (missing RESEND_API_KEY)'),
        { statusCode: 503 }
      );
    }
  
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from,
        to: [toEmail],
        subject: `Your OrderUstaad Owner PIN reset code: ${code}`,
        text: `Use code ${code} to reset the Owner PIN for ${storeName}. It expires in 10 minutes. If you did not request this, ignore this email.`,
      }),
    });
  
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      console.error('Resend API error:', res.status, body);
      throw Object.assign(new Error('Could not deliver reset email'), { statusCode: 502 });
    }
  }