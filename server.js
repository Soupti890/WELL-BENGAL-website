import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import compress from '@fastify/compress';
import { MongoClient } from 'mongodb';
import { z } from 'zod';

/* =========================================================================
   1. ENVIRONMENT CONFIGURATION (FAIL-FAST VALIDATION)
   ========================================================================= */
const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  TRUST_PROXY: z.string().default('true').transform(v => v === 'true'),
  MONGODB_URI: z.string().min(1, 'MONGODB_URI is required'),
  MONGODB_DB_NAME: z.string().default('well_bengal'),
  ALLOWED_ORIGINS: z.string().min(1, 'ALLOWED_ORIGINS is required'),
  DATA_ENCRYPTION_KEY: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, 'DATA_ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)'),
  PARTNER_ADMIN_KEY: z
    .string()
    .min(24, 'PARTNER_ADMIN_KEY must be at least 24 characters'),
  TURNSTILE_SECRET_KEY: z.string().default(''),
  ALERT_WEBHOOK_URL: z.union([z.string().url(), z.literal('')]).default('')
});

const envParsed = envSchema.safeParse(process.env);
if (!envParsed.success) {
  console.error('❌ Invalid environment configuration:');
  for (const issue of envParsed.error.issues) {
    console.error(`  - ${issue.path.join('.')}: ${issue.message}`);
  }
  process.exit(1);
}

const config = {
  ...envParsed.data,
  allowedOriginsList: envParsed.data.ALLOWED_ORIGINS
    .split(',')
    .map(origin => origin.trim().replace(/\/$/, ''))
    .filter(Boolean)
};

/* =========================================================================
   2. CRYPTOGRAPHY (AES-256-GCM PII ENCRYPTION + TIMING-SAFE AUTH)
   ========================================================================= */
const AES_KEY = Buffer.from(config.DATA_ENCRYPTION_KEY, 'hex');

function encryptField(plaintext) {
  if (!plaintext) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptField(payload) {
  if (!payload) return '';
  const [ivHex, tagHex, encHex] = payload.split(':');
  if (!ivHex || !tagHex || !encHex) return '';
  const decipher = crypto.createDecipheriv('aes-256-gcm', AES_KEY, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encHex, 'hex')),
    decipher.final()
  ]);
  return decrypted.toString('utf8');
}

function verifyAdminToken(providedToken) {
  if (typeof providedToken !== 'string' || providedToken.length === 0) return false;
  const a = crypto.createHash('sha256').update(providedToken).digest();
  const b = crypto.createHash('sha256').update(config.PARTNER_ADMIN_KEY).digest();
  return crypto.timingSafeEqual(a, b);
}

function generateRefId(prefix = 'WB') {
  return `${prefix}-${crypto.randomInt(100000, 999999)}`;
}

function hashIp(ip) {
  return crypto
    .createHash('sha256')
    .update(`${ip}:${config.DATA_ENCRYPTION_KEY}`)
    .digest('hex')
    .slice(0, 16);
}

/* =========================================================================
   3. MONGODB DATABASE + ATOMIC DOUBLE-BOOKING PROTECTION
   ========================================================================= */
const mongoClient = new MongoClient(config.MONGODB_URI, {
  maxPoolSize: 10,
  serverSelectionTimeoutMS: 5000
});

await mongoClient.connect();
const db = mongoClient.db(config.MONGODB_DB_NAME);
const bookingsCol = db.collection('bookings');
const enquiriesCol = db.collection('enquiries');

await Promise.all([
  bookingsCol.createIndex({ ref_id: 1 }, { unique: true }),
  // Guarantees zero race-condition double bookings for active slots
  bookingsCol.createIndex(
    { booking_date: 1, slot_time: 1 },
    {
      unique: true,
      name: 'idx_active_booking_slot',
      partialFilterExpression: { is_active: true }
    }
  ),
  bookingsCol.createIndex({ booking_date: 1 }),
  enquiriesCol.createIndex({ ref_id: 1 }, { unique: true }),
  enquiriesCol.createIndex({ created_at: -1 })
]);

const dbOps = {
  async ping() {
    await db.command({ ping: 1 });
  },

  async getBookedSlotsForDate(bookingDate) {
    return bookingsCol
      .find(
        { booking_date: bookingDate, is_active: true },
        { projection: { _id: 0, slot_time: 1 } }
      )
      .toArray();
  },

  async insertBooking(data) {
    return bookingsCol.insertOne({
      ...data,
      status: 'pending',
      is_active: true,
      created_at: new Date().toISOString()
    });
  },

  async insertEnquiry(data) {
    return enquiriesCol.insertOne({
      ...data,
      status: 'new',
      created_at: new Date().toISOString()
    });
  },

  async listBookings(limit, offset) {
    const docs = await bookingsCol
      .find({}, { projection: { is_active: 0 } })
      .sort({ booking_date: 1, slot_time: 1 })
      .skip(offset)
      .limit(limit)
      .toArray();
    return docs.map(({ _id, ...rest }) => ({ id: _id.toString(), ...rest }));
  },

  async updateBookingStatus(status, refId) {
    return bookingsCol.findOneAndUpdate(
      { ref_id: refId },
      { $set: { status, is_active: status !== 'cancelled' } },
      { returnDocument: 'after', projection: { is_active: 0 } }
    );
  },

  async listEnquiries(limit, offset) {
    const docs = await enquiriesCol
      .find({})
      .sort({ created_at: -1 })
      .skip(offset)
      .limit(limit)
      .toArray();
    return docs.map(({ _id, ...rest }) => ({ id: _id.toString(), ...rest }));
  }
};

/* =========================================================================
   4. WEBSITE KNOWLEDGE BASE (GROUNDED AI Q&A ENGINE)
   ========================================================================= */
const ALLOWED_SERVICES = [
  'Corporate Strategy',
  'Digital & AI Transformation',
  'Operational Excellence',
  'M&A & Due Diligence',
  'Change Management',
  'Financial Restructuring',
  'Not sure yet — General Diagnostic'
];

const ALLOWED_MODES = [
  '30-Min Phone / Video Call',
  'In-Person (Bhadreswar Office)'
];

const SLOTS_MON_FRI = ['11:00 AM', '12:30 PM', '03:00 PM', '05:00 PM', '06:30 PM', '07:30 PM'];
const SLOTS_SATURDAY = ['11:00 AM', '12:30 PM', '02:30 PM', '04:00 PM', '05:00 PM'];

const QA_KB = [
  {
    id: 'corporate_strategy',
    keywords: ['corporate strategy', 'market entry', 'competitive positioning', 'portfolio', 'growth strategy', 'roadmap'],
    answer: '01 · Corporate Strategy covers market entry & expansion, competitive positioning, and portfolio & growth roadmaps designed to capture share — not just describe it.',
    suggestedService: 'Corporate Strategy'
  },
  {
    id: 'digital_ai',
    keywords: ['digital', 'ai', 'artificial intelligence', 'cloud', 'rpa', 'automation', 'erp', 'legacy'],
    answer: '02 · Digital & AI Transformation covers enterprise AI deployment, legacy cloud migration, and workflow automation (RPA). Example: we consolidated 14 legacy ERP systems across 40+ hubs, achieving 22% lower holding costs and 99.4% fulfilment accuracy.',
    suggestedService: 'Digital & AI Transformation'
  },
  {
    id: 'operational_excellence',
    keywords: ['operational', 'operations', 'supply chain', 'lean', 'procurement', 'logistics', 'bottleneck'],
    answer: '03 · Operational Excellence eliminates bottlenecks across supply chain resilience, lean process re-engineering, and strategic procurement to release capital you already own.',
    suggestedService: 'Operational Excellence'
  },
  {
    id: 'ma_due_diligence',
    keywords: ['m&a', 'merger', 'acquisition', 'due diligence', 'valuation', 'synergy', 'post-merger'],
    answer: '04 · M&A & Due Diligence provides commercial due diligence, valuation & synergy modelling, and post-merger integration — backed by an NDA before the first data request.',
    suggestedService: 'M&A & Due Diligence'
  },
  {
    id: 'change_management',
    keywords: ['change management', 'organisational design', 'organizational', 'executive alignment', 'upskilling', 'adoption'],
    answer: '05 · Change Management covers organisational design, executive alignment, and upskilling & adoption so transformations survive their launch.',
    suggestedService: 'Change Management'
  },
  {
    id: 'financial_restructuring',
    keywords: ['financial', 'restructuring', 'cash flow', 'working capital', 'liquidity', 'pricing', 'margin', 'debt'],
    answer: '06 · Financial Restructuring stabilizes cash flow through working capital & liquidity management, pricing & margin architecture, and debt & capital advisory.',
    suggestedService: 'Financial Restructuring'
  },
  {
    id: 'services_overview',
    keywords: ['service', 'services', 'practice', 'practices', 'capabilities', 'offer', 'what do you do'],
    answer: 'Well Bengal Consultancy Services operates six practices: 01. Corporate Strategy, 02. Digital & AI Transformation, 03. Operational Excellence, 04. M&A & Due Diligence, 05. Change Management, and 06. Financial Restructuring.'
  },
  {
    id: 'method',
    keywords: ['method', 'approach', 'process', 'how do you work', 'stages', 'audit', 'blueprint', 'execution', 'handover'],
    answer: 'Our 4-stage method: 01. Audit & Discovery (2–3 weeks on site → written diagnostic), 02. Strategic Blueprint (owned action plan with KPIs & dates), 03. Hands-On Execution (weekly review tracking), and 04. Scale & Handover (documented processes, trained owners & live reporting pack).'
  },
  {
    id: 'deliverables',
    keywords: ['deliverable', 'deliverables', 'artefact', 'output', 'what do we get', 'reporting pack'],
    answer: 'Every engagement delivers four practical artefacts: a ranked written diagnostic with evidence, an owned action plan, a live reporting pack built in your own tools, and trained internal owners.'
  },
  {
    id: 'timelines',
    keywords: ['timeline', 'how long', 'duration', 'weeks', 'months'],
    answer: 'Initial discovery call: 30 minutes (free, no obligation). Diagnostic: 2–4 weeks. Full transformation: 3–9 months.'
  },
  {
    id: 'fees',
    keywords: ['fee', 'fees', 'price', 'pricing', 'cost', 'charge', 'how much', 'retainer', 'invoice', 'free'],
    answer: 'Your first 30-minute consultation is free with no obligation. Scope and fees are agreed in writing upfront (no surprise invoices), sized for regional businesses without metro-firm retainers, with milestone-linked fees on transformation engagements.'
  },
  {
    id: 'nda',
    keywords: ['nda', 'confidential', 'confidentiality', 'privacy', 'secret', 'data'],
    answer: 'We sign an NDA before the first data request, work on your systems wherever possible, never discuss enquiries outside the firm, and never name a client without written permission.'
  },
  {
    id: 'hours_contact',
    keywords: ['hour', 'hours', 'open', 'closed', 'sunday', 'saturday', 'phone', 'call', 'number', 'whatsapp', 'contact'],
    answer: 'Office hours: Mon–Fri 10:30–20:30, Saturday 10:30–18:00, Sunday closed. Call or WhatsApp +91 87776 85339. A partner replies within one business day (same-day callback if you leave a message).'
  },
  {
    id: 'location',
    keywords: ['address', 'location', 'where', 'office', 'bhadreswar', 'hooghly', 'kolkata', 'directions', 'map'],
    answer: 'Our office is at K.G.R.S. Path, Bhadreswar Station Road, near Subrata Pally Club, Bhadreswar, West Bengal 712124. We serve businesses across Bhadreswar, Hooghly, Kolkata, and eastern India.'
  },
  {
    id: 'who_we_serve',
    keywords: ['client', 'clients', 'who do you serve', 'industry', 'industries', 'family', 'founder', 'manufacturer', 'trading', 'fintech'],
    answer: 'We serve six client profiles across eastern India: founder-led businesses, 2nd/3rd-gen family enterprises, mid-market manufacturers, trading & distribution firms, services & professional firms, and new-economy/fintech companies.'
  },
  {
    id: 'results_reviews',
    keywords: ['review', 'reviews', 'rating', 'google', 'case study', 'roi', 'results', 'proof', 'testimonial'],
    answer: 'We hold a 5.0★ rating from 9 Google reviews (including Tiyasha Sadhu, Tapati Majumdar, and Anurag Roy), +240% average client ROI, 12+ enterprise projects, and 96% client retention — including $28M new ARR in 6 months for a Series C fintech and 22% lower holding costs across 40+ hubs for a manufacturer.'
  },
  {
    id: 'about_values',
    keywords: ['about', 'story', 'why', 'principle', 'principles', 'value', 'values', 'honesty', 'plain language'],
    answer: 'We stay past the slide deck to execute. Our 5 principles: Honesty, Evidence, Skin in the Game, Confidentiality, and Handover. Our 4 values: Plain language, Respect for the floor, Local accountability, and No surprises on fees.'
  }
];

function answerFromWebsite(rawQuestion) {
  const text = String(rawQuestion || '').toLowerCase().trim();

  if (/\b(book|appointment|schedule|consultation|discovery call|meeting|slot|reserve)\b/i.test(text)) {
    const matchedService = ALLOWED_SERVICES.find(s => text.includes(s.toLowerCase().split(' ')[0])) || null;
    return { intent: 'booking', answer: null, suggestedService: matchedService };
  }

  let best = null;
  let bestScore = 0;

  for (const entry of QA_KB) {
    let score = 0;
    for (const kw of entry.keywords) {
      if (text.includes(kw)) score += kw.includes(' ') ? 3 : 2;
    }
    if (score > bestScore) {
      bestScore = score;
      best = entry;
    }
  }

  if (best && bestScore > 0) {
    return {
      intent: best.id,
      answer: best.answer,
      suggestedService: best.suggestedService || null
    };
  }

  return {
    intent: 'fallback',
    answer: 'I can only answer using information published on Well Bengal Consultancy Services’ website (our 6 practices, 4-stage method, timelines, fees/NDA, case studies, reviews, hours, and Bhadreswar office). For anything beyond the website, book a free 30-minute call or call +91 87776 85339.',
    suggestedService: null
  };
}

/* =========================================================================
   5. FASTIFY v5 SERVER + SECURITY PLUGINS
   ========================================================================= */
const app = Fastify({
  trustProxy: config.TRUST_PROXY,
  bodyLimit: 16 * 1024, // 16 KB hard limit against payload floods
  requestTimeout: 10_000,
  logger: {
    level: config.NODE_ENV === 'production' ? 'info' : 'debug',
    redact: [
      'req.headers.authorization',
      'req.headers.cookie',
      'body.email',
      'body.phone',
      'body.name'
    ]
  }
});

app.addHook('onClose', async () => {
  await mongoClient.close();
});

await app.register(helmet, {
  contentSecurityPolicy: false,
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true }
});


await app.register(cors, {
  origin: (origin, cb) => {
    if (!origin) return cb(null, true); // Allow health checks & server-to-server calls
    const normalized = origin.replace(/\/$/, '');
    if (config.allowedOriginsList.includes(normalized)) return cb(null, true);
    cb(new Error('Origin not allowed by CORS'), false);
  },
  methods: ['GET', 'POST', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
});

await app.register(compress, { global: true, threshold: 512 });

await app.register(rateLimit, {
  global: true,
  max: 120,
  timeWindow: '1 minute',
  errorResponseBuilder: (_req, ctx) => ({
    error: 'RATE_LIMITED',
    message: `Too many requests. Please retry after ${ctx.after}.`
  })
});

/* =========================================================================
   6. IST TIMEZONE HELPERS, SLOT CACHE & ANTI-BOT GUARD
   ========================================================================= */
const slotCache = new Map();
const SLOT_CACHE_TTL_MS = 60_000;

function getCachedSlots(dateStr) {
  const entry = slotCache.get(dateStr);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    slotCache.delete(dateStr);
    return null;
  }
  return entry.data;
}

function setCachedSlots(dateStr, data) {
  slotCache.set(dateStr, { data, expiresAt: Date.now() + SLOT_CACHE_TTL_MS });
}

function getTodayIST() {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());
}

function getDayOfWeekFromISO(dateStr) {
  const [y, m, d] = dateStr.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d)).getUTCDay();
}

function getAllowedSlotsForDate(dateStr) {
  const dow = getDayOfWeekFromISO(dateStr);
  if (dow === 0) return [];
  return dow === 6 ? SLOTS_SATURDAY : SLOTS_MON_FRI;
}

function formatZodIssues(zodError) {
  return zodError.issues.map(i => ({ field: i.path.join('.'), message: i.message }));
}

async function verifyTurnstile(token, ip) {
  if (!config.TURNSTILE_SECRET_KEY) return true;
  if (!token) return false;
  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        secret: config.TURNSTILE_SECRET_KEY,
        response: token,
        remoteip: ip
      }),
      signal: AbortSignal.timeout(4000)
    });
    const data = await res.json();
    return Boolean(data.success);
  } catch {
    return false;
  }
}

function notifyPartnerAsync(eventType, summaryObj) {
  if (!config.ALERT_WEBHOOK_URL) return;
  fetch(config.ALERT_WEBHOOK_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ eventType, timestamp: new Date().toISOString(), ...summaryObj }),
    signal: AbortSignal.timeout(4000)
  }).catch(err => app.log.warn({ err }, 'Partner webhook notification failed'));
}

/* =========================================================================
   7. REQUEST SCHEMAS & AUTH GUARD
   ========================================================================= */
const dateQuerySchema = z.object({
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD format')
});

const paginationQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0)
});

const aiAskSchema = z.object({
  question: z.string().trim().min(1).max(300)
});

const bookingSchema = z.object({
  service: z.enum(ALLOWED_SERVICES),
  mode: z.enum(ALLOWED_MODES),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD format'),
  time: z.string().min(5).max(12),
  name: z.string().trim().min(2).max(100),
  phone: z.string().trim().regex(/^\+?[0-9\s\-()]{10,18}$/, 'Invalid phone number'),
  email: z.string().trim().email().max(150),
  company: z.string().trim().max(500).optional().default('General business discussion'),
  website_url: z.string().optional().default(''), // Silent honeypot
  turnstileToken: z.string().optional().default('')
});

const enquirySchema = z.object({
  name: z.string().trim().min(2).max(100),
  phone: z.string().trim().regex(/^\+?[0-9\s\-()]{10,18}$/, 'Invalid phone number'),
  email: z.string().trim().email().max(150),
  company: z.string().trim().max(120).optional().default('Not specified'),
  service: z.enum(ALLOWED_SERVICES),
  message: z.string().trim().min(5).max(1500),
  website_url: z.string().optional().default(''),
  turnstileToken: z.string().optional().default('')
});

const refParamSchema = z.object({
  refId: z.string().regex(/^WB-\d{6}$/, 'Invalid booking reference ID')
});

const adminStatusSchema = z.object({
  status: z.enum(['pending', 'confirmed', 'cancelled'])
});

async function requirePartnerAuth(req, reply) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!verifyAdminToken(token)) {
    return reply.code(401).send({
      error: 'UNAUTHORIZED',
      message: 'Valid partner admin token required.'
    });
  }
}

/* =========================================================================
   8. API ROUTES
   ========================================================================= */

// Root & Health Check
const htmlCandidates = [
  path.resolve(process.cwd(), 'index.html'),
  path.resolve(process.cwd(), 'public', 'index.html'),
  path.resolve(process.cwd(), 'frontend', 'index.html')
];
const indexHtmlPath = htmlCandidates.find(p => fs.existsSync(p));
const indexHtml = indexHtmlPath ? fs.readFileSync(indexHtmlPath, 'utf8') : null;

app.get('/', async (_req, reply) => {
  if (!indexHtml) {
    return reply.code(404).send({
      error: 'INDEX_NOT_FOUND',
      message: 'index.html was not found in the root, /public, or /frontend folder.'
    });
  }
  return reply.type('text/html; charset=utf-8').send(indexHtml);
});

app.get('/health', async (_req, reply) => {
  try {
    await dbOps.ping();
    return { status: 'ok', database: 'connected', timestamp: new Date().toISOString() };
  } catch (err) {
    app.log.error({ err }, 'Database health check failed');
    return reply.code(503).send({ status: 'degraded', database: 'disconnected' });
  }
});

// Available Slots for a Date
app.get('/api/slots', async (req, reply) => {
  const parsed = dateQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }

  const { date } = parsed.data;
  const todayIST = getTodayIST();

  if (date < todayIST) {
    return { date, closed: true, reason: 'Past date', availableSlots: [], bookedSlots: [] };
  }

  const allowedSlots = getAllowedSlotsForDate(date);
  if (allowedSlots.length === 0) {
    return { date, closed: true, reason: 'Office is closed on Sundays', availableSlots: [], bookedSlots: [] };
  }

  const cached = getCachedSlots(date);
  if (cached) return cached;

  const bookedRows = await dbOps.getBookedSlotsForDate(date);
  const bookedSet = new Set(bookedRows.map(r => r.slot_time));
  const availableSlots = allowedSlots.filter(slot => !bookedSet.has(slot));

  const payload = {
    date,
    closed: false,
    availableSlots,
    bookedSlots: Array.from(bookedSet)
  };

  setCachedSlots(date, payload);
  return payload;
});

// Grounded Website Q&A
app.post('/api/ai/ask', { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } }, async (req, reply) => {
  const parsed = aiAskSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }
  return answerFromWebsite(parsed.data.question);
});

// Create Booking
app.post('/api/bookings', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (req, reply) => {
  const parsed = bookingSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }

  const data = parsed.data;

  // Silent honeypot trap for bots
  if (data.website_url && data.website_url.trim().length > 0) {
    return reply.code(201).send({
      refId: generateRefId('WB'),
      status: 'pending',
      date: data.date,
      time: data.time
    });
  }

  const humanOk = await verifyTurnstile(data.turnstileToken, req.ip);
  if (!humanOk) {
    return reply.code(403).send({ error: 'BOT_CHECK_FAILED', message: 'Security verification failed.' });
  }

  if (data.date < getTodayIST()) {
    return reply.code(400).send({ error: 'INVALID_DATE', message: 'Cannot book a date in the past.' });
  }

  const allowedSlots = getAllowedSlotsForDate(data.date);
  if (!allowedSlots.includes(data.time)) {
    return reply.code(400).send({ error: 'INVALID_SLOT', message: 'Selected time slot is not available on this day.' });
  }

  const baseDoc = {
    service: data.service,
    mode: data.mode,
    booking_date: data.date,
    slot_time: data.time,
    name_enc: encryptField(data.name),
    phone_enc: encryptField(data.phone),
    email_enc: encryptField(data.email),
    company_enc: encryptField(data.company),
    client_ip_hash: hashIp(req.ip)
  };

  for (let attempt = 0; attempt < 3; attempt++) {
    const refId = generateRefId('WB');
    try {
      await dbOps.insertBooking({ ref_id: refId, ...baseDoc });
      slotCache.delete(data.date);

      notifyPartnerAsync('booking_created', {
        refId,
        service: data.service,
        mode: data.mode,
        date: data.date,
        time: data.time
      });

      return reply.code(201).send({
        refId,
        status: 'pending',
        service: data.service,
        mode: data.mode,
        date: data.date,
        time: data.time
      });
    } catch (err) {
      if (err?.code === 11000) {
        if (err?.keyPattern?.booking_date || err?.message?.includes('idx_active_booking_slot')) {
          slotCache.delete(data.date);
          return reply.code(409).send({
            error: 'SLOT_TAKEN',
            message: 'This slot was just booked. Please select another time.'
          });
        }
        // ref_id collision — retry with a fresh ID
        continue;
      }
      throw err;
    }
  }

  return reply.code(500).send({ error: 'BOOKING_FAILED', message: 'Could not generate a unique booking reference.' });
});

// Create Enquiry
app.post('/api/enquiries', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (req, reply) => {
  const parsed = enquirySchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }

  const data = parsed.data;

  // Silent honeypot trap for bots
  if (data.website_url && data.website_url.trim().length > 0) {
    return reply.code(201).send({ refId: generateRefId('ENQ'), status: 'new' });
  }

  const humanOk = await verifyTurnstile(data.turnstileToken, req.ip);
  if (!humanOk) {
    return reply.code(403).send({ error: 'BOT_CHECK_FAILED', message: 'Security verification failed.' });
  }

  const baseDoc = {
    service: data.service,
    name_enc: encryptField(data.name),
    phone_enc: encryptField(data.phone),
    email_enc: encryptField(data.email),
    company_enc: encryptField(data.company),
    message_enc: encryptField(data.message),
    client_ip_hash: hashIp(req.ip)
  };

  for (let attempt = 0; attempt < 3; attempt++) {
    const refId = generateRefId('ENQ');
    try {
      await dbOps.insertEnquiry({ ref_id: refId, ...baseDoc });

      notifyPartnerAsync('enquiry_created', {
        refId,
        service: data.service
      });

      return reply.code(201).send({
        refId,
        status: 'new',
        service: data.service
      });
    } catch (err) {
      if (err?.code === 11000) continue;
      throw err;
    }
  }

  return reply.code(500).send({ error: 'ENQUIRY_FAILED', message: 'Could not save enquiry.' });
});

// Admin: List Bookings (decrypted)
app.get('/api/admin/bookings', { preHandler: requirePartnerAuth }, async (req, reply) => {
  const parsed = paginationQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }

  const { limit, offset } = parsed.data;
  const rows = await dbOps.listBookings(limit, offset);

  const bookings = rows.map(row => ({
    id: row.id,
    refId: row.ref_id,
    service: row.service,
    mode: row.mode,
    date: row.booking_date,
    time: row.slot_time,
    name: decryptField(row.name_enc),
    phone: decryptField(row.phone_enc),
    email: decryptField(row.email_enc),
    company: decryptField(row.company_enc),
    status: row.status,
    createdAt: row.created_at
  }));

  return { bookings, limit, offset };
});

// Admin: Update Booking Status
app.patch('/api/admin/bookings/:refId', { preHandler: requirePartnerAuth }, async (req, reply) => {
  const paramParsed = refParamSchema.safeParse(req.params);
  if (!paramParsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(paramParsed.error) });
  }

  const bodyParsed = adminStatusSchema.safeParse(req.body);
  if (!bodyParsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(bodyParsed.error) });
  }

  try {
    const updated = await dbOps.updateBookingStatus(bodyParsed.data.status, paramParsed.data.refId);
    if (!updated) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: 'Booking not found.' });
    }

    slotCache.delete(updated.booking_date);
    return { refId: updated.ref_id, status: updated.status };
  } catch (err) {
    if (err?.code === 11000) {
      return reply.code(409).send({
        error: 'SLOT_TAKEN',
        message: 'Cannot reactivate this booking because another active booking holds the same slot.'
      });
    }
    throw err;
  }
});

// Admin: List Enquiries (decrypted)
app.get('/api/admin/enquiries', { preHandler: requirePartnerAuth }, async (req, reply) => {
  const parsed = paginationQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_ERROR', details: formatZodIssues(parsed.error) });
  }

  const { limit, offset } = parsed.data;
  const rows = await dbOps.listEnquiries(limit, offset);

  const enquiries = rows.map(row => ({
    id: row.id,
    refId: row.ref_id,
    service: row.service,
    name: decryptField(row.name_enc),
    phone: decryptField(row.phone_enc),
    email: decryptField(row.email_enc),
    company: decryptField(row.company_enc),
    message: decryptField(row.message_enc),
    status: row.status,
    createdAt: row.created_at
  }));

  return { enquiries, limit, offset };
});

/* =========================================================================
   9. START SERVER & GRACEFUL SHUTDOWN
   ========================================================================= */
const shutdown = async signal => {
  app.log.info({ signal }, 'Shutting down server...');
  try {
    await app.close();
    process.exit(0);
  } catch (err) {
    app.log.error({ err }, 'Error during shutdown');
    process.exit(1);
  }
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

try {
  await app.listen({ host: config.HOST, port: config.PORT });
  app.log.info(`Server listening on http://${config.HOST}:${config.PORT}`);
} catch (err) {
  app.log.error({ err }, 'Failed to start server');
  await mongoClient.close();
  process.exit(1);
     }
