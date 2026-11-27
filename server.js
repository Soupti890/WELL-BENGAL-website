import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import compress from '@fastify/compress';
import Database from 'better-sqlite3';
import { z } from 'zod';

/* =========================================================================
   1. ENVIRONMENT CONFIGURATION (FAIL-FAST VALIDATION)
   ========================================================================= */
const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  TRUST_PROXY: z.string().default('true').transform(v => v === 'true'),
  DB_PATH: z.string().default('./data/well_bengal.sqlite'),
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
   3. SQLITE WAL DATABASE + ATOMIC DOUBLE-BOOKING PROTECTION
   ========================================================================= */
const resolvedDbPath = path.resolve(process.cwd(), config.DB_PATH);
fs.mkdirSync(path.dirname(resolvedDbPath), { recursive: true });

const db = new Database(resolvedDbPath);
db.pragma('journal_mode = WAL');
db.pragma('synchronous = NORMAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
  CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_id TEXT NOT NULL UNIQUE,
    service TEXT NOT NULL,
    mode TEXT NOT NULL,
    booking_date TEXT NOT NULL,
    slot_time TEXT NOT NULL,
    name_enc TEXT NOT NULL,
    phone_enc TEXT NOT NULL,
    email_enc TEXT NOT NULL,
    company_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'cancelled')),
    client_ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  -- Guarantees zero race-condition double bookings for active slots
  CREATE UNIQUE INDEX IF NOT EXISTS idx_active_booking_slot
    ON bookings(booking_date, slot_time)
    WHERE status IN ('pending', 'confirmed');

  CREATE INDEX IF NOT EXISTS idx_bookings_date ON bookings(booking_date);

  CREATE TABLE IF NOT EXISTS enquiries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_id TEXT NOT NULL UNIQUE,
    service TEXT NOT NULL,
    name_enc TEXT NOT NULL,
    phone_enc TEXT NOT NULL,
    email_enc TEXT NOT NULL,
    company_enc TEXT NOT NULL,
    message_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reviewed', 'archived')),
    client_ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const statements = {
  getBookedSlotsForDate: db.prepare(`
    SELECT slot_time FROM bookings
    WHERE booking_date = ? AND status IN ('pending', 'confirmed')
  `),
  insertBooking: db.prepare(`
    INSERT INTO bookings (
      ref_id, service, mode, booking_date, slot_time,
      name_enc, phone_enc, email_enc, company_enc, client_ip_hash
    ) VALUES (
      @ref_id, @service, @mode, @booking_date, @slot_time,
      @name_enc, @phone_enc, @email_enc, @company_enc, @client_ip_hash
    )
  `),
  insertEnquiry: db.prepare(`
    INSERT INTO enquiries (
      ref_id, service, name_enc, phone_enc, email_enc, company_enc, message_enc, client_ip_hash
    ) VALUES (
      @ref_id, @service, @name_enc, @phone_enc, @email_enc, @company_enc, @message_enc, @client_ip_hash
    )
  `),
  listBookings: db.prepare(`
    SELECT * FROM bookings ORDER BY booking_date ASC, slot_time ASC LIMIT ? OFFSET ?
  `),
  updateBookingStatus: db.prepare(`
    UPDATE bookings SET status = ? WHERE ref_id = ?
  `),
  listEnquiries: db.prepare(`
    SELECT * FROM enquiries ORDER BY created_at DESC LIMIT ? OFFSET ?
  `)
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

await app.register(helmet, {
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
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
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!verifyAdminToken(token)) {
    return reply.code(401).send({ error: 'UNAUTHORIZED', message: 'Valid partner credentials required.' });
  }
}

/* =========================================================================
   8. PUBLIC API ROUTES
   ========================================================================= */
app.get('/health', async () => ({
  status: 'ok',
  service: 'well-bengal-api',
  dateIST: getTodayIST()
}));

// Fast cached slot availability
app.get('/api/v1/slots', {
  config: { rateLimit: { max: 60, timeWindow: '1 minute' } }
}, async (req, reply) => {
  const parsed = dateQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'INVALID_DATE', details: formatZodIssues(parsed.error) });
  }

  const { date } = parsed.data;
  if (date < getTodayIST()) {
    return reply.code(400).send({ error: 'PAST_DATE', message: 'Cannot book dates in the past.' });
  }

  const cached = slotCache.get(date);
  if (cached && cached.expiresAt > Date.now()) {
    return reply.header('Cache-Control', 'public, max-age=15').send(cached.payload);
  }

  const dow = getDayOfWeekFromISO(date);
  const allSlots = getAllowedSlotsForDate(date);
  const bookedSet = new Set(statements.getBookedSlotsForDate.all(date).map(r => r.slot_time));
  const availableSlots = allSlots.filter(slot => !bookedSet.has(slot));

  const payload = {
    date,
    closed: dow === 0,
    hours: dow === 0 ? 'Closed' : dow === 6 ? '10:30–18:00 IST' : '10:30–20:30 IST',
    availableSlots
  };

  slotCache.set(date, { expiresAt: Date.now() + 15_000, payload });
  return reply.header('Cache-Control', 'public, max-age=15').send(payload);
});

// Grounded AI Q&A
app.post('/api/v1/ai/ask', {
  config: { rateLimit: { max: 40, timeWindow: '1 minute' } }
}, async (req, reply) => {
  const parsed = aiAskSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'INVALID_QUESTION', message: 'Please enter a concise question.' });
  }
  return reply.send(answerFromWebsite(parsed.data.question));
});

// Atomic encrypted appointment booking
app.post('/api/v1/bookings', {
  config: { rateLimit: { max: 5, timeWindow: '15 minutes' } }
}, async (req, reply) => {
  const parsed = bookingSchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_FAILED', details: formatZodIssues(parsed.error) });
  }

  const data = parsed.data;

  // Silent honeypot
  if (data.website_url.trim().length > 0) {
    return reply.code(201).send({ refId: generateRefId('WB'), status: 'pending' });
  }

  if (!(await verifyTurnstile(data.turnstileToken, req.ip))) {
    return reply.code(403).send({ error: 'BOT_CHECK_FAILED', message: 'Security verification failed.' });
  }

  if (data.date < getTodayIST()) {
    return reply.code(400).send({ error: 'PAST_DATE', message: 'Please choose today or a future date.' });
  }

  const allowedSlots = getAllowedSlotsForDate(data.date);
  if (allowedSlots.length === 0) {
    return reply.code(400).send({ error: 'CLOSED_SUNDAY', message: 'Our Bhadreswar office is closed on Sundays.' });
  }
  if (!allowedSlots.includes(data.time)) {
    return reply.code(400).send({ error: 'INVALID_SLOT', message: 'Selected time is outside working hours.' });
  }

  const refId = generateRefId('WB');

  try {
    statements.insertBooking.run({
      ref_id: refId,
      service: data.service,
      mode: data.mode,
      booking_date: data.date,
      slot_time: data.time,
      name_enc: encryptField(data.name),
      phone_enc: encryptField(data.phone),
      email_enc: encryptField(data.email),
      company_enc: encryptField(data.company),
      client_ip_hash: hashIp(req.ip)
    });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      slotCache.delete(data.date);
      return reply.code(409).send({
        error: 'SLOT_TAKEN',
        message: 'That slot was just reserved by another client. Please choose another time.'
      });
    }
    throw err;
  }

  slotCache.delete(data.date);
  notifyPartnerAsync('NEW_BOOKING', {
    refId,
    service: data.service,
    mode: data.mode,
    date: data.date,
    time: data.time
  });

  const waText = [
    'Hello Well Bengal Consultancy Services,',
    '',
    `*Appointment Request (${refId})*`,
    `Practice: ${data.service}`,
    `Format: ${data.mode}`,
    `Date: ${data.date}`,
    `Time: ${data.time} (30-min consultation)`,
    `Name: ${data.name}`,
    `Phone: ${data.phone}`
  ].join('\n');

  return reply.code(201).send({
    refId,
    status: 'pending',
    whatsappUrl: `https://wa.me/918777685339?text=${encodeURIComponent(waText)}`
  });
});

// Encrypted contact form enquiry
app.post('/api/v1/enquiries', {
  config: { rateLimit: { max: 5, timeWindow: '15 minutes' } }
}, async (req, reply) => {
  const parsed = enquirySchema.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'VALIDATION_FAILED', details: formatZodIssues(parsed.error) });
  }

  const data = parsed.data;
  if (data.website_url.trim().length > 0) {
    return reply.code(201).send({ refId: generateRefId('ENQ'), status: 'received' });
  }

  if (!(await verifyTurnstile(data.turnstileToken, req.ip))) {
    return reply.code(403).send({ error: 'BOT_CHECK_FAILED', message: 'Security verification failed.' });
  }

  const refId = generateRefId('ENQ');
  statements.insertEnquiry.run({
    ref_id: refId,
    service: data.service,
    name_enc: encryptField(data.name),
    phone_enc: encryptField(data.phone),
    email_enc: encryptField(data.email),
    company_enc: encryptField(data.company),
    message_enc: encryptField(data.message),
    client_ip_hash: hashIp(req.ip)
  });

  notifyPartnerAsync('NEW_ENQUIRY', { refId, service: data.service });
  return reply.code(201).send({ refId, status: 'received' });
});
/* =========================================================================
   9. PROTECTED PARTNER ADMIN ROUTES
   ========================================================================= */
app.get('/api/v1/admin/bookings', {
  preHandler: requirePartnerAuth,
  config: { rateLimit: { max: 20, timeWindow: '1 minute' } }
}, async (req) => {
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 100);
  const offset = Math.max(Number(req.query.offset) || 0, 0);

  return statements.listBookings.all(limit, offset).map(r => ({
    refId: r.ref_id,
    service: r.service,
    mode: r.mode,
    date: r.booking_date,
    time: r.slot_time,
    status: r.status,
    name: decryptField(r.name_enc),
    phone: decryptField(r.phone_enc),
    email: decryptField(r.email_enc),
    company: decryptField(r.company_enc),
    createdAt: r.created_at
  }));
});

app.patch('/api/v1/admin/bookings/:refId', {
  preHandler: requirePartnerAuth,
  config: { rateLimit: { max: 20, timeWindow: '1 minute' } }
}, async (req, reply) => {
  const paramsParsed = refParamSchema.safeParse(req.params);
  if (!paramsParsed.success) {
    return reply.code(400).send({ error: 'INVALID_REF_ID' });
  }
  const bodyParsed = adminStatusSchema.safeParse(req.body);
  if (!bodyParsed.success) {
    return reply.code(400).send({ error: 'INVALID_STATUS' });
  }

  const result = statements.updateBookingStatus.run(bodyParsed.data.status, paramsParsed.data.refId);
  if (result.changes === 0) {
    return reply.code(404).send({ error: 'NOT_FOUND' });
  }
  slotCache.clear();
  return { refId: paramsParsed.data.refId, status: bodyParsed.data.status };
});

app.get('/api/v1/admin/enquiries', {
  preHandler: requirePartnerAuth,
  config: { rateLimit: { max: 20, timeWindow: '1 minute' } }
}, async (req) => {
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 100);
  const offset = Math.max(Number(req.query.offset) || 0, 0);

  return statements.listEnquiries.all(limit, offset).map(r => ({
    refId: r.ref_id,
    service: r.service,
    status: r.status,
    name: decryptField(r.name_enc),
    phone: decryptField(r.phone_enc),
    email: decryptField(r.email_enc),
    company: decryptField(r.company_enc),
    message: decryptField(r.message_enc),
    createdAt: r.created_at
  }));
});

/* =========================================================================
   9B. MOBILE-FRIENDLY PARTNER ADMIN PAGE (/admin)
   ========================================================================= */
app.get('/admin', async (_req, reply) => {
  reply
    .header(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
    )
    .type('text/html; charset=utf-8')
    .send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Well Bengal · Partner Desk</title>
<style>
  body { font-family: system-ui, sans-serif; background: #091622; color: #F3EFE6; margin: 0; padding: 16px; }
  h1 { font-size: 1.25rem; color: #C49E57; margin: 0 0 12px; }
  .box { background: #0E1F2F; border: 1px solid rgba(255,255,255,0.12); padding: 14px; border-radius: 8px; margin-bottom: 14px; }
  input { width: 100%; box-sizing: border-box; padding: 12px; border: 1px solid #C49E57; background: #091622; color: #fff; border-radius: 6px; font-size: 16px; margin-bottom: 10px; }
  button, a.btn { display: inline-block; padding: 10px 14px; border: none; border-radius: 6px; font-weight: 600; font-size: 0.85rem; text-decoration: none; cursor: pointer; }
  .gold { background: #C49E57; color: #091622; }
  .dark { background: #1A3147; color: #F3EFE6; }
  .red { background: #7F1D1D; color: #FEE2E2; }
  .tabs { display: flex; gap: 8px; margin-bottom: 12px; }
  .card { background: #0E1F2F; border-left: 3px solid #C49E57; padding: 14px; border-radius: 6px; margin-bottom: 12px; font-size: 0.9rem; line-height: 1.5; }
  .meta { color: #98AAB9; font-size: 0.8rem; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 0.72rem; text-transform: uppercase; background: #1A3147; color: #C49E57; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
</style>
</head>
<body>
  <h1>Well Bengal · Database Viewer</h1>
  <div id="loginBox" class="box">
    <input id="keyInput" type="password" placeholder="Paste PARTNER_ADMIN_KEY" />
    <button class="gold" style="width:100%" onclick="unlock()">Open Database</button>
    <p id="err" style="color:#FCA5A5;font-size:0.85rem;margin:8px 0 0;"></p>
  </div>

  <div id="panel" style="display:none;">
    <div class="tabs">
      <button class="gold" onclick="loadData('bookings')">Bookings</button>
      <button class="dark" onclick="loadData('enquiries')">Enquiries</button>
      <button class="dark" onclick="loadData(currentTab)">Refresh</button>
    </div>
    <div id="list"></div>
  </div>

<script>
  let adminKey = '';
  let currentTab = 'bookings';

  const esc = s => String(s || '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));

  async function unlock() {
    adminKey = document.getElementById('keyInput').value.trim();
    document.getElementById('err').textContent = '';
    const ok = await loadData('bookings');
    if (ok) {
      document.getElementById('loginBox').style.display = 'none';
      document.getElementById('panel').style.display = 'block';
    } else {
      document.getElementById('err').textContent = 'Invalid PARTNER_ADMIN_KEY.';
    }
  }

  async function loadData(tab) {
    currentTab = tab;
    const res = await fetch('/api/v1/admin/' + tab, {
      headers: { Authorization: 'Bearer ' + adminKey }
    });
    if (!res.ok) return false;
    const rows = await res.json();
    const list = document.getElementById('list');

    if (!rows.length) {
      list.innerHTML = '<div class="box">No ' + tab + ' saved yet.</div>';
      return true;
    }

    list.innerHTML = rows.map(r => tab === 'bookings' ? \`
      <div class="card">
        <div><strong>\${esc(r.refId)}</strong> · <span class="badge">\${esc(r.status)}</span></div>
        <div><strong>\${esc(r.date)} at \${esc(r.time)}</strong> (\${esc(r.mode)})</div>
        <div>Practice: \${esc(r.service)}</div>
        <div>Client: \${esc(r.name)} · \${esc(r.phone)}</div>
        <div class="meta">\${esc(r.email)} · \${esc(r.company)}</div>
        <div class="actions">
          <button class="gold" onclick="setStatus('\${esc(r.refId)}','confirmed')">Confirm</button>
          <button class="red" onclick="setStatus('\${esc(r.refId)}','cancelled')">Cancel Slot</button>
          <a class="btn dark" href="tel:\${esc(r.phone)}">Call</a>
        </div>
      </div>\` : \`
      <div class="card">
        <div><strong>\${esc(r.refId)}</strong> · \${esc(r.service)}</div>
        <div>Client: \${esc(r.name)} · \${esc(r.phone)}</div>
        <div class="meta">\${esc(r.email)} · \${esc(r.company)}</div>
        <div style="margin-top:6px;">\${esc(r.message)}</div>
      </div>\`
    ).join('');
    return true;
  }

  async function setStatus(refId, status) {
    await fetch('/api/v1/admin/bookings/' + encodeURIComponent(refId), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + adminKey },
      body: JSON.stringify({ status })
    });
    loadData('bookings');
  }
</script>
</body>
</html>`);
});
/* =========================================================================
   10. GRACEFUL SHUTDOWN & STARTUP
   ========================================================================= */
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, async () => {
    app.log.info(`Shutting down gracefully on ${signal}...`);
    await app.close();
    db.close();
    process.exit(0);
  });
}

await app.listen({ host: config.HOST, port: config.PORT });
