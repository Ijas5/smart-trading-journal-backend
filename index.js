
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const Decimal = require('decimal.js');

Decimal.set({ precision: 80 });

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRADE_RETURN = "*, to_char(trade_date, 'YYYY-MM-DD') AS trade_date";
const JOURNAL_RETURN = "*, to_char(entry_date, 'YYYY-MM-DD') AS entry_date";
const STATS_SQL = `COUNT(*) AS total_trades,
  COUNT(*) FILTER (WHERE profit_loss > 0) AS wins,
  COUNT(*) FILTER (WHERE profit_loss < 0) AS losses,
  COALESCE(SUM(profit_loss), 0) AS net_profit`;

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const bad = message => {
  throw new ApiError(400, message);
};

const wrap = handler => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);

function text(value, name, max, optional = false) {
  if (optional && (value === null || value === undefined)) return '';
  if (typeof value !== 'string') bad(`${name} must be text`);

  const clean = value.trim();

  if ((!optional && !clean) || clean.length > max) {
    bad(`Invalid ${name} (maximum ${max} characters)`);
  }

  return clean;
}

function date(value, name) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    bad(`${name} must be YYYY-MM-DD`);
  }

  const parsed = new Date(`${value}T00:00:00.000Z`);

  if (
    !Number.isFinite(parsed.getTime()) ||
    parsed.toISOString().slice(0, 10) !== value ||
    value < '0001-01-01'
  ) {
    bad(`Invalid ${name}`);
  }

  return value;
}

function numeric(value, name, { optional = false, positive = false } = {}) {
  if (
    value === null ||
    value === undefined ||
    (typeof value === 'string' && !value.trim())
  ) {
    if (optional) return null;
    bad(`${name} is required`);
  }

  if (typeof value !== 'string' && typeof value !== 'number') {
    bad(`Invalid ${name}`);
  }

  let result;

  try {
    result = new Decimal(value);
  } catch {
    bad(`Invalid ${name}`);
  }

  if (
    !result.isFinite() ||
    result.abs().gt('1e15') ||
    result.decimalPlaces() > 12 ||
    (positive && !result.gt(0))
  ) {
    bad(`${name} must be ${positive ? 'positive, ' : ''}finite, within ±1e15, and have at most 12 decimal places`);
  }

  return result;
}

function id(value, name = 'ID') {
  if (typeof value !== 'string' || !UUID.test(value)) {
    bad(`Invalid ${name}`);
  }

  return value.toLowerCase();
}

function objectBody(req, _res, next) {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    return next(new ApiError(400, 'A JSON object is required'));
  }

  next();
}

function readConfig(env = process.env) {
  const secret = env.JWT_SECRET;

  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) {
    throw new Error('JWT_SECRET must contain at least 32 bytes');
  }

  const origins = (env.CORS_ORIGINS || 'http://localhost:4200')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);

  if (origins.includes('*')) {
    throw new Error('Use explicit CORS_ORIGINS, not *');
  }

  for (const origin of origins) {
    const url = new URL(origin);

    if (!['http:', 'https:'].includes(url.protocol) || url.origin !== origin) {
      throw new Error(`Invalid CORS origin: ${origin}`);
    }
  }

  const timezone = env.APP_TIMEZONE || 'Asia/Kolkata';
  new Intl.DateTimeFormat('en', { timeZone: timezone }).format();

  const multipliers = JSON.parse(env.PNL_MULTIPLIERS_JSON || '{}');

  if (!multipliers || typeof multipliers !== 'object' || Array.isArray(multipliers)) {
    throw new Error('Invalid PNL_MULTIPLIERS_JSON');
  }

  const checked = {};

  for (const [pair, value] of Object.entries(multipliers)) {
    const multiplier = numeric(value, 'P/L multiplier', { positive: true });
    checked[pair.trim().toUpperCase()] = multiplier.toString();
  }

  const legacy = env.LEGACY_PNL_MULTIPLIER
    ? numeric(env.LEGACY_PNL_MULTIPLIER, 'Legacy P/L multiplier', { positive: true }).toString()
    : null;

  const trustProxy = Number(env.TRUST_PROXY_HOPS || 0);

  if (!Number.isInteger(trustProxy) || trustProxy < 0 || trustProxy > 10) {
    throw new Error('Invalid TRUST_PROXY_HOPS');
  }

  const expiresIn = env.JWT_EXPIRES_IN || '1d';

  jwt.sign({}, secret, {
    subject: 'config-check',
    algorithm: 'HS256',
    expiresIn
  });

  return {
    secret,
    origins,
    timezone,
    multipliers: checked,
    legacy,
    trustProxy,
    expiresIn,
    rateLimits: true
  };
}

function createApp(pool, config) {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use(helmet());

  app.use(cors({
    origin(origin, callback) {
      if (!origin || config.origins.includes(origin)) {
        return callback(null, true);
      }

      callback(new ApiError(403, 'Origin not allowed'));
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
  }));

  app.use(express.json({ limit: '32kb' }));

  if (config.rateLimits !== false) {
    app.use('/api', rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: 300,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: {
        success: false,
        error: 'Too many requests. Please try later.'
      }
    }));
  }

  const authLimit = config.rateLimits === false
    ? (_req, _res, next) => next()
    : rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 20,
        standardHeaders: 'draft-7',
        legacyHeaders: false,
        message: {
          success: false,
          error: 'Too many authentication attempts. Please try later.'
        }
      });

  // Public liveness endpoint.
  app.get('/', (_req, res) => {
    res.json({
      success: true,
      service: 'Trading journal API'
    });
  });

  // Database health endpoint.
  app.get('/health', wrap(async (_req, res) => {
    await pool.query('SELECT 1');
    res.json({ success: true });
  }));

  // REGISTER
  app.post('/api/auth/register', authLimit, objectBody, wrap(async (req, res) => {
    const name = text(req.body.full_name, 'full name', 200);
    const email = text(req.body.email, 'email', 254).toLowerCase();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      bad('Invalid email');
    }

    const password = req.body.password;

    if (
      typeof password !== 'string' ||
      password.length < 8 ||
      Buffer.byteLength(password, 'utf8') > 72
    ) {
      bad('Password must be at least 8 characters and at most 72 UTF-8 bytes');
    }

    const existing = await pool.query(
      'SELECT id FROM users WHERE lower(email) = $1 LIMIT 1',
      [email]
    );

    if (existing.rows.length) {
      throw new ApiError(409, 'Account already exists');
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      'INSERT INTO users (full_name, email, password_hash) VALUES ($1,$2,$3) RETURNING id, full_name, email',
      [name, email, hash]
    );

    res.status(201).json({
      success: true,
      user: result.rows[0]
    });
  }));

  // LOGIN
  app.post('/api/auth/login', authLimit, objectBody, wrap(async (req, res) => {
    const email = text(req.body.email, 'email', 254).toLowerCase();
    const password = req.body.password;

    if (
      typeof password !== 'string' ||
      !password ||
      Buffer.byteLength(password) > 4096
    ) {
      bad('Invalid password');
    }

    const result = await pool.query(
      'SELECT id, full_name, email, password_hash FROM users WHERE lower(email) = $1 LIMIT 1',
      [email]
    );

    const user = result.rows[0];

    const matches = await bcrypt.compare(
      password,
      user ? user.password_hash : dummyHash
    );

    if (!user || !matches) {
      throw new ApiError(401, 'Invalid email or password');
    }

    const token = jwt.sign({}, config.secret, {
      subject: String(user.id),
      expiresIn: config.expiresIn,
      algorithm: 'HS256'
    });

    res.json({
      success: true,
      token,
      userId: user.id,
      full_name: user.full_name,
      email: user.email
    });
  }));

  // AUTHENTICATION MIDDLEWARE
  app.use('/api', wrap(async (req, _res, next) => {
    const header = req.get('Authorization') || '';
    const match = /^Bearer\s+(\S+)$/i.exec(header);

    if (!match) {
      throw new ApiError(401, 'Bearer token required');
    }

    let claims;

    try {
      claims = jwt.verify(match[1], config.secret, {
        algorithms: ['HS256']
      });
    } catch {
      throw new ApiError(401, 'Invalid or expired token');
    }

    if (
      !claims ||
      typeof claims !== 'object' ||
      typeof claims.sub !== 'string' ||
      !UUID.test(claims.sub) ||
      typeof claims.exp !== 'number'
    ) {
      throw new ApiError(401, 'Invalid token claims');
    }

    req.userId = claims.sub.toLowerCase();

    const user = await pool.query(
      'SELECT id FROM users WHERE id = $1',
      [req.userId]
    );

    if (!user.rows.length) {
      throw new ApiError(401, 'Account no longer exists');
    }

    next();
  }));

  const self = (req, _res, next) => {
    try {
      if (id(req.params.userId, 'user ID') !== req.userId) {
        throw new ApiError(403, 'Access denied');
      }

      next();
    } catch (error) {
      next(error);
    }
  };

  function bodyOwner(req) {
    if (
      req.body.user_id !== undefined &&
      id(req.body.user_id, 'user ID') !== req.userId
    ) {
      throw new ApiError(403, 'Access denied');
    }
  }

  // TRADE VALIDATION
  function parseTrade(body) {
    const tradeDate = date(body.trade_date, 'Trade date');
    const pair = text(body.pair, 'pair', 30).toUpperCase();
    const notes = text(body.notes, 'notes', 5000, true);

    const isQuick =
      body.result !== undefined ||
      body.trade_type === 'Quick';

    if (isQuick) {
      if (
        body.trade_type !== undefined &&
        body.trade_type !== 'Quick'
      ) {
        bad('Conflicting trade type and result');
      }

      if (body.result !== 'profit' && body.result !== 'loss') {
        bad('Quick Trade result must be profit or loss');
      }

      const pnl = numeric(body.profit_loss, 'P/L');

      if (
        (body.result === 'profit' && !pnl.gt(0)) ||
        (body.result === 'loss' && !pnl.lt(0))
      ) {
        bad('P/L sign must match result');
      }

      for (const key of [
        'entry_price',
        'exit_price',
        'lot_size',
        'stop_loss',
        'take_profit'
      ]) {
        if (
          body[key] !== undefined &&
          body[key] !== null &&
          body[key] !== ''
        ) {
          bad(`Quick Trade must not include ${key}`);
        }
      }

      return {
        kind: 'Quick',
        values: [
          tradeDate,
          pair,
          'Quick',
          null,
          null,
          null,
          null,
          null,
          pnl.toString(),
          notes
        ]
      };
    }

    if (!['Buy', 'Sell'].includes(body.trade_type)) {
      bad('Direction must be Buy or Sell');
    }

    const entry = numeric(body.entry_price, 'Entry price', { positive: true });
    const exit = numeric(body.exit_price, 'Exit price', { positive: true });
    const lot = numeric(body.lot_size, 'Lot size', { positive: true });
    const sl = numeric(body.stop_loss, 'Stop loss', {
      positive: true,
      optional: true
    });
    const tp = numeric(body.take_profit, 'Take profit', {
      positive: true,
      optional: true
    });

    const multiplier = config.multipliers[pair] || config.legacy;

    if (!multiplier) {
      throw new ApiError(
        422,
        `No P/L multiplier configured for ${pair}. Configure an instrument/account-specific value.`
      );
    }

    const difference = body.trade_type === 'Buy'
      ? exit.minus(entry)
      : entry.minus(exit);

    const pnl = difference.times(lot).times(multiplier);

    if (!pnl.isFinite() || pnl.abs().gt('1e15')) {
      bad('Calculated P/L exceeds the supported range');
    }

    return {
      kind: body.trade_type,
      values: [
        tradeDate,
        pair,
        body.trade_type,
        entry.toString(),
        exit.toString(),
        lot.toString(),
        sl?.toString() ?? null,
        tp?.toString() ?? null,
        pnl.toString(),
        notes
      ]
    };
  }

  // ADD TRADE
  app.post('/api/trades', objectBody, wrap(async (req, res) => {
    bodyOwner(req);

    const trade = parseTrade(req.body);

    const result = await pool.query(
      `INSERT INTO trades
       (user_id, trade_date, pair, trade_type, entry_price, exit_price,
        lot_size, stop_loss, take_profit, profit_loss, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       RETURNING ${TRADE_RETURN}`,
      [req.userId, ...trade.values]
    );

    res.status(201).json({
      success: true,
      trade: result.rows[0]
    });
  }));

  // BEST AND WORST TRADES
  app.get('/api/trades/best-worst/:userId', self, wrap(async (req, res) => {
    const [best, worst] = await Promise.all([
      pool.query(
        `SELECT ${TRADE_RETURN}
         FROM trades
         WHERE user_id=$1 AND profit_loss IS NOT NULL
         ORDER BY profit_loss DESC, trades.trade_date DESC, id
         LIMIT 1`,
        [req.userId]
      ),
      pool.query(
        `SELECT ${TRADE_RETURN}
         FROM trades
         WHERE user_id=$1 AND profit_loss IS NOT NULL
         ORDER BY profit_loss ASC, trades.trade_date DESC, id
         LIMIT 1`,
        [req.userId]
      )
    ]);

    res.json({
      success: true,
      best: best.rows[0] ?? null,
      worst: worst.rows[0] ?? null
    });
  }));

  // GET ALL TRADES
  app.get('/api/trades/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT ${TRADE_RETURN}
       FROM trades
       WHERE user_id=$1
       ORDER BY trades.trade_date DESC, trades.created_at DESC, trades.id`,
      [req.userId]
    );

    res.json({
      success: true,
      trades: result.rows
    });
  }));

  // DELETE TRADE
  app.delete('/api/trades/:tradeId', wrap(async (req, res) => {
    const tradeId = id(req.params.tradeId, 'trade ID');

    const result = await pool.query(
      'DELETE FROM trades WHERE id=$1 AND user_id=$2 RETURNING id',
      [tradeId, req.userId]
    );

    if (!result.rows.length) {
      throw new ApiError(404, 'Trade not found');
    }

    res.json({
      success: true,
      message: 'Trade deleted'
    });
  }));

  // UPDATE TRADE
  app.put('/api/trades/:tradeId', objectBody, wrap(async (req, res) => {
    bodyOwner(req);

    const tradeId = id(req.params.tradeId, 'trade ID');
    const trade = parseTrade(req.body);
    const quick = trade.kind === 'Quick';

    const result = await pool.query(
      `UPDATE trades
       SET trade_date=$1, pair=$2, trade_type=$3, entry_price=$4,
           exit_price=$5, lot_size=$6, stop_loss=$7, take_profit=$8,
           profit_loss=$9, notes=$10
       WHERE id=$11 AND user_id=$12
       AND ${quick ? "trade_type = 'Quick'" : "trade_type IN ('Buy','Sell')"}
       RETURNING ${TRADE_RETURN}`,
      [...trade.values, tradeId, req.userId]
    );

    if (!result.rows.length) {
      throw new ApiError(404, 'Trade not found or trade kind does not match');
    }

    res.json({
      success: true,
      trade: result.rows[0]
    });
  }));

  // ADD JOURNAL ENTRY
  app.post('/api/journal', objectBody, wrap(async (req, res) => {
    bodyOwner(req);

    const result = await pool.query(
      `INSERT INTO journal_entry
       (user_id, entry_date, emotion_before, emotion_after, lesson_learned)
       VALUES ($1,$2,$3,$4,$5)
       RETURNING ${JOURNAL_RETURN}`,
      [
        req.userId,
        date(req.body.entry_date, 'Entry date'),
        text(req.body.emotion_before, 'emotion before', 200, true),
        text(req.body.emotion_after, 'emotion after', 200, true),
        text(req.body.lesson_learned, 'lesson', 5000)
      ]
    );

    res.status(201).json({
      success: true,
      entry: result.rows[0]
    });
  }));

  // GET JOURNAL ENTRIES
  app.get('/api/journal/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT ${JOURNAL_RETURN}
       FROM journal_entry
       WHERE user_id=$1
       ORDER BY journal_entry.entry_date DESC,
                journal_entry.created_at DESC,
                journal_entry.id`,
      [req.userId]
    );

    res.json({
      success: true,
      entries: result.rows
    });
  }));

  // DASHBOARD STATISTICS
  app.get('/api/dashboard/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT ${STATS_SQL}
       FROM trades
       WHERE user_id=$1`,
      [req.userId]
    );

    res.json({
      success: true,
      stats: result.rows[0]
    });
  }));

  // WEEKLY SUMMARY
  app.get('/api/summary/weekly/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT ${STATS_SQL}
       FROM trades
       WHERE user_id=$1
       AND trade_date BETWEEN
       (now() AT TIME ZONE $2)::date - 6
       AND (now() AT TIME ZONE $2)::date`,
      [req.userId, config.timezone]
    );

    res.json({
      success: true,
      summary: result.rows[0],
      period: 'Today and previous six calendar days',
      timezone: config.timezone
    });
  }));

  // MONTHLY SUMMARY
  app.get('/api/summary/monthly/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT to_char(trade_date, 'YYYY-MM') AS month,
       ${STATS_SQL}
       FROM trades
       WHERE user_id=$1 AND trade_date IS NOT NULL
       GROUP BY to_char(trade_date, 'YYYY-MM')
       ORDER BY month DESC`,
      [req.userId]
    );

    res.json({
      success: true,
      summary: result.rows
    });
  }));

  // EQUITY CURVE
  app.get('/api/equity/:userId', self, wrap(async (req, res) => {
    const result = await pool.query(
      `SELECT to_char(trade_date, 'YYYY-MM-DD') AS date,
       SUM(COALESCE(SUM(profit_loss),0))
       OVER (ORDER BY trade_date) AS equity
       FROM trades
       WHERE user_id=$1 AND trade_date IS NOT NULL
       GROUP BY trade_date
       ORDER BY trade_date`,
      [req.userId]
    );

    res.json({
      success: true,
      curve: result.rows,
      basis: 'Cumulative recorded P/L; excludes deposits, withdrawals and starting balance'
    });
  }));

  // 404 HANDLER
  app.use((_req, res) => {
    res.status(404).json({
      success: false,
      error: 'Route not found'
    });
  });

  // GLOBAL ERROR HANDLER
  app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') {
      return res.status(400).json({
        success: false,
        error: 'Invalid JSON'
      });
    }

    if (error.type === 'entity.too.large') {
      return res.status(413).json({
        success: false,
        error: 'Request too large'
      });
    }

    if (error instanceof ApiError) {
      return res.status(error.status).json({
        success: false,
        error: error.message
      });
    }

    if (error.code === '23505') {
      return res.status(409).json({
        success: false,
        error: 'Record already exists'
      });
    }

    if (
      ['23503', '23502', '23514', '22P02', '22003', '22007', '22008']
        .includes(error.code)
    ) {
      return res.status(400).json({
        success: false,
        error: 'Invalid database field value'
      });
    }

    // Do not log request bodies, tokens, SQL parameters or credentials.
    console.error(
      'API error:',
      error.code || error.name || 'Error'
    );

    res.status(500).json({
      success: false,
      error: 'Internal server error'
    });
  });

  return app;
}

// Hashed once per process.
const dummyHash = bcrypt.hashSync(
  'not-a-real-account-password',
  12
);

// APPLICATION STARTUP
if (require.main === module) {
  const config = readConfig();
  const pool = require('./db');

  const app = createApp(pool, config);
  const port = Number(process.env.PORT || 5000);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid PORT');
  }

  if (config.legacy) {
    console.warn(
      'Legacy P/L multiplier enabled: this is NOT a universal currency-risk formula.'
    );
  }

  console.log('Checking PostgreSQL database connection...');
  console.log('DATABASE_URL configured:', Boolean(process.env.DATABASE_URL));

  pool.query('SELECT 1')
    .then(() => {
      console.log('PostgreSQL database connected successfully.');

      const server = app.listen(port, '0.0.0.0', () => {
        console.log(`Trading journal API listening on port ${port}`);
      });

      server.on('error', (error) => {
        console.error('Server failed to listen:', error.message);
        process.exitCode = 1;
        void pool.end();
      });

      function shutdown() {
        console.log('Shutting down server...');

        server.close(() => {
          void pool.end().then(() => process.exit(0));
        });

        setTimeout(() => process.exit(1), 10000).unref();
      }

      process.once('SIGTERM', shutdown);
      process.once('SIGINT', shutdown);
    })
    .catch((error) => {
      console.error('PostgreSQL database connection failed.');

      // Safe diagnostic information; never print connection credentials.
      console.error('Database error details:', {
        message: error.message,
        code: error.code,
        severity: error.severity,
        syscall: error.syscall,
        address: error.address,
        port: error.port
      });

      process.exitCode = 1;

      void pool.end().catch(() => {
        console.error('Error while closing PostgreSQL connection pool.');
      });
    });
}

module.exports = {
  createApp,
  readConfig
};
