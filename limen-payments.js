'use strict';

const { randomUUID } = require('node:crypto');
const QRCode = require('qrcode');
const provider = require('./limen-provider');
// A malformed menu must never disable unrelated checkout methods or
// prevent recovery of payments that have already reached the provider.
let cart;
try { cart = require('./limen-cart'); }
catch { console.error('[LimenThai] Invalid menu in index.html. New quotes are disabled.'); }

// Separate from MealPoint's subscriptions and from unpaid/ordinary cafe orders.
const schema = `
  CREATE TABLE IF NOT EXISTS smoke_limen_payments (
    id UUID PRIMARY KEY,
    telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
    request_id TEXT NOT NULL,
    partner_id TEXT NOT NULL UNIQUE,
    provider_id TEXT,
    test BOOLEAN NOT NULL,
    state TEXT NOT NULL DEFAULT 'new'
      CHECK (state IN ('new','creating','pending','paid','declined','expired')),
    total_thb INT NOT NULL CHECK (total_thb>0),
    snapshot JSONB NOT NULL,
    payer_phone TEXT,
    quoted_rub TEXT, quoted_rate TEXT, quote_until TIMESTAMPTZ,
    amount_rub TEXT, provider_rate TEXT, payment_url TEXT, expires_at TIMESTAMPTZ,
    paid_at TIMESTAMPTZ, held_bonus INT NOT NULL DEFAULT 0,
    order_id BIGINT UNIQUE REFERENCES orders(id), order_number TEXT,
    lease UUID, lease_until TIMESTAMPTZ, last_error TEXT,
    attempts INTEGER NOT NULL DEFAULT 0, checked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (telegram_id,test,request_id), UNIQUE (test,provider_id)
  );
  CREATE UNIQUE INDEX IF NOT EXISTS smoke_limen_one_active
    ON smoke_limen_payments(telegram_id,test)
    WHERE state IN ('creating','pending') OR (state='paid' AND NOT test AND order_id IS NULL);
  CREATE INDEX IF NOT EXISTS smoke_limen_check
    ON smoke_limen_payments(test,checked_at) WHERE state IN ('creating','pending');
`;

const messages = {
  INVALID_CART: 'Обновите меню и проверьте состав заказа.',
  INVALID_PHONE: 'Укажите телефон плательщика СБП с кодом страны и проверьте номер для связи.',
  INVALID_SCHEDULE: 'Проверьте дату и время получения заказа по Пхукету.',
  INVALID_BONUS: 'Изменился доступный баланс бонусов. Обновите корзину.',
  TOTAL_CHANGED: 'Сумма изменилась. Обновите меню и проверьте корзину.',
  BOT_QUEUE_UNAVAILABLE: 'Не удалось подключить приём заказов. Сообщите менеджеру.',
  ALREADY_PENDING: 'Есть незавершённый платёж. Сначала проверьте его статус.',
  INVALID_REQUEST: 'Обновите данные заказа.',
  NOT_FOUND: 'Платёж не найден.',
  TOO_MANY_REQUESTS: 'Слишком много запросов. Подождите минуту.'
};
function codeOf(error) {
  if (Object.hasOwn(messages, error?.message)) return error.message;
  if (error?.constraint === 'smoke_limen_one_active') return 'ALREADY_PENDING';
  return provider.safeError(error);
}
function fail(code) { throw new Error(code); }
const openPayment = "(state IN ('creating','pending') OR (state='paid' AND NOT test AND order_id IS NULL))";
const idFormat = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const rubFormat = /^\d{1,12}\.\d{2}$/;

async function transaction(pool, fn) {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const result = await fn(db);
    await db.query('COMMIT');
    return result;
  } catch (error) {
    await db.query('ROLLBACK').catch(() => {});
    throw error;
  } finally { db.release(); }
}

// Live checkout requires the shared tgfoodbot queue. Never take payment first
// and only then discover a standalone Mini App or an older bot database.
async function assertQueue(db) {
  const { rows } = await db.query(`
    SELECT has_table_privilege(to_regclass('smoke_web_order_jobs'),'INSERT') AS jobs,
           has_sequence_privilege(to_regclass('sm_order_number_seq'),'USAGE') AS seq,
           has_table_privilege('orders','INSERT') AND has_table_privilege('order_items','INSERT')
           AND has_table_privilege('loyalty_transactions','INSERT') AND has_table_privilege('users','UPDATE') AS writes,
           (SELECT count(*)=9 FROM pg_attribute WHERE attrelid='orders'::regclass AND NOT attisdropped
            AND attname IN ('order_number','fulfillment_type','bonus_used','cashback_percent','cashback_earned',
                            'loyalty_request_id','payment_receipt_received_at','customer_latitude','customer_longitude')) AS fields
  `);
  if (!rows[0].jobs || !rows[0].seq || !rows[0].fields || !rows[0].writes) fail('BOT_QUEUE_UNAVAILABLE');
}

async function describe(p) {
  if (!p) return null;
  let url = null, qr = null;
  const pending = p.state === 'pending';
  const expired = p.expires_at && new Date(p.expires_at).getTime() <= Date.now();
  if (pending && p.payment_url && p.expires_at && !expired) {
    try { url = provider.paymentUrl(p.payment_url, p.test); } catch { /* Do not expose unsafe links. */ }
    if (url) {
      try { qr = await QRCode.toDataURL(url, { width: 320, margin: 3 }); }
      catch { /* A supported payment link is still usable by itself. */ }
    }
  }
  const o = p.snapshot;
  return {
    id:p.id, state:p.state, test:p.test, totalThb:p.total_thb,
    amountRub:p.amount_rub || p.quoted_rub, rate:p.provider_rate || p.quoted_rate,
    quoteExpiresAt:p.quote_until, expiresAt:p.expires_at, paymentUrl:url, qr,
    paymentLinkIssue:pending && !url && !expired, amountChanged:!!p.amount_rub && p.amount_rub !== p.quoted_rub,
    orderNumber:p.order_number, orderRequestId:p.request_id,
    method:o.fulfillmentType, date:o.orderDate, time:o.orderTime,
    items:o.items.map(({name,qty}) => ({name,qty})),
    errorCode:p.last_error || null
  };
}

// The tgfoodbot queue reconstructs full receipts (including Telegram ID,
// destination and holiday slot) only for records with source='website'.
// smoke_limen_payments.order_id distinguishes these Mini App orders.
async function finalize(db, p, cashbackBySpend) {
  if (p.test || p.order_id || p.state !== 'paid' || !p.provider_id || !p.paid_at) return;
  const o = p.snapshot;
  if (p.held_bonus !== o.bonusRequested || o.itemsTotal - p.held_bonus + o.delivery !== p.total_thb) fail('TOTAL_CHANGED');
  const {rows:[user]} = await db.query(
    'SELECT bonus_balance,lifetime_spend,manual_spend FROM users WHERE telegram_id=$1 FOR UPDATE', [p.telegram_id]);
  const before = Math.max(Number(user.lifetime_spend), Number(user.manual_spend), 0);
  const percent = cashbackBySpend(before);
  const base = o.itemsTotal - p.held_bonus;
  const earned = Math.floor(base * percent / 100);
  const balance = Number(user.bonus_balance);
  const requestId = 'limen:' + p.id;
  const payment = 'Банк РФ · LimenThai · ' + p.amount_rub + ' ₽';
  const {rows:[order]} = await db.query(`
    INSERT INTO orders (order_number,telegram_id,source,customer_name,phone,address,address_plain,payment_method,
      delivery_fee,items_total,discount_percent,discount_amount,bonus_used,cashback_percent,cashback_earned,
      total,order_when,order_date,order_time,comment,status,fulfillment_type,loyalty_request_id,
      payment_receipt_received_at,customer_latitude,customer_longitude)
    VALUES ('SM-'||nextval('sm_order_number_seq')::text,$1,'website',$2,$3,$4,$5,$6,
      $7,$8,0,$9,$9,$10,$11,$12,$13,$14,$15,$16,'created',$17,$18,$19,$20,$21)
    RETURNING id,order_number`,
  [p.telegram_id,o.name,o.phone,o.address,o.address_plain,payment,o.delivery,o.itemsTotal,p.held_bonus,
    percent,earned,p.total_thb,o.orderWhen,o.orderDate,o.orderTime,o.comment,o.fulfillmentType,requestId,p.paid_at,
    o.location?.lat ?? null,o.location?.lng ?? null]);
  for (const item of o.items) {
    await db.query('INSERT INTO order_items(order_id,item_name,quantity,unit_price,image_url) VALUES ($1,$2,$3,$4,$5)',
      [order.id,item.name,item.qty,item.price,item.img]);
  }
  await db.query('UPDATE users SET bonus_balance=$2,lifetime_spend=$3,updated_at=now() WHERE telegram_id=$1',
    [p.telegram_id,balance+earned,before+base]);
  await db.query(`INSERT INTO loyalty_transactions
    (request_id,telegram_id,order_ref,items_total,delivery_fee,bonus_used,cashback_percent,cashback_earned,
     balance_before,balance_after,lifetime_spend_before,lifetime_spend_after)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
  [requestId,p.telegram_id,order.order_number,o.itemsTotal,o.delivery,p.held_bonus,percent,earned,
    balance+p.held_bonus,balance+earned,before,before+base]);
  await db.query('INSERT INTO smoke_web_order_jobs(order_id,latitude,longitude,delivery_district) VALUES ($1,$2,$3,$4)',
    [order.id,o.location?.lat ?? null,o.location?.lng ?? null,o.deliveryDistrict]);
  await db.query(`UPDATE smoke_limen_payments SET order_id=$2,order_number=$3,held_bonus=0,
      last_error=NULL,checked_at=now() WHERE id=$1`, [p.id,order.id,order.order_number]);
}

function createPayments(pool, cashbackBySpend) {
  const one = async (sql, args) => (await pool.query(sql, args)).rows[0];
  const owned = async (owner,id,test) => {
    const p = await one('SELECT * FROM smoke_limen_payments WHERE id=$1 AND telegram_id=$2 AND test=$3',[id,owner,test]);
    if (!p) fail('NOT_FOUND');
    return p;
  };
  const active = (owner,test) => one(`SELECT * FROM smoke_limen_payments WHERE telegram_id=$1 AND test=$2 AND ${openPayment}`,[owner,test]);

  async function quote(owner, body, test) {
    if (!cart) fail('INVALID_CART');
    const o = cart.normalizeOrder(body.order, body.payerPhone);
    const payer = o.payerPhone;
    delete o.payerPhone;
    const existing = await one(`SELECT *, snapshot=$4::jsonb AS same_cart FROM smoke_limen_payments
      WHERE telegram_id=$1 AND request_id=$2 AND test=$3`,[owner,o.orderRequestId,test,JSON.stringify(o)]);
    if (existing) {
      if (!existing.same_cart || (existing.payer_phone && existing.payer_phone !== payer)) fail('TOTAL_CHANGED');
      if (existing.state !== 'new') return existing;
    }
    if (await active(owner,test)) fail('ALREADY_PENDING');
    if (!test) await assertQueue(pool);
    const user = await one('SELECT bonus_balance FROM users WHERE telegram_id=$1',[owner]);
    if (!user) fail('NOT_FOUND');
    if (o.bonusRequested > Number(user.bonus_balance)) fail('INVALID_BONUS');
    const q = await provider.quote(o.total);
    const id = existing?.id || randomUUID();
    const row = await one(`INSERT INTO smoke_limen_payments
      (id,telegram_id,request_id,partner_id,test,total_thb,snapshot,payer_phone,quoted_rub,quoted_rate,quote_until)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
      ON CONFLICT (telegram_id,test,request_id) DO UPDATE
        SET quoted_rub=EXCLUDED.quoted_rub,quoted_rate=EXCLUDED.quoted_rate,quote_until=EXCLUDED.quote_until
        WHERE smoke_limen_payments.state='new' AND smoke_limen_payments.snapshot=EXCLUDED.snapshot
          AND smoke_limen_payments.payer_phone=EXCLUDED.payer_phone
      RETURNING *`,[id,owner,o.orderRequestId,'SF-'+id,test,o.total,JSON.stringify(o),payer,q.amount_rub,q.rate,q.valid_until]);
    if (!row) fail('ALREADY_PENDING');
    return row;
  }

  // Serialize competing Pay requests without holding SQL locks during HTTP.
  async function start(p, accepted) {
    if (p.state !== 'new') return p;
    if (p.quoted_rub !== accepted || +p.quote_until <= Date.now()) fail('PRICE_CHANGED');
    const q = await provider.quote(p.total_thb);
    if (q.amount_rub !== accepted) fail('PRICE_CHANGED');
    return transaction(pool, async db => {
      const {rows:[row]} = await db.query('SELECT * FROM smoke_limen_payments WHERE id=$1 FOR UPDATE',[p.id]);
      if (!row) fail('NOT_FOUND');
      if (row.state !== 'new') return row;
      if (row.quoted_rub !== accepted || +row.quote_until <= Date.now() || Date.parse(q.valid_until) <= Date.now()) fail('PRICE_CHANGED');
      if (!cart) fail('INVALID_CART');
      if (!cart.validTime(row.snapshot)) fail('INVALID_SCHEDULE');
      // Reject stale quotes, but never reprice an already issued invoice.
      const o = row.snapshot;
      if (o.fulfillmentType === 'DELIVERY' && cart.deliveryFeeForDistrict(o.deliveryDistrict, o.holiday) !== o.delivery) {
        fail('TOTAL_CHANGED');
      }
      const hold = row.test ? 0 : row.snapshot.bonusRequested;
      if (!row.test) {
        await assertQueue(db);
        const result = await db.query(`UPDATE users SET bonus_balance=bonus_balance-$2,updated_at=now()
            WHERE telegram_id=$1 AND bonus_balance >= $2 RETURNING telegram_id`,[row.telegram_id,hold]);
        if (!result.rowCount) fail('INVALID_BONUS');
      }
      // Partial unique index prevents another tab from starting a second bill.
      const saved = await db.query(`UPDATE smoke_limen_payments SET state='creating',held_bonus=$2,
         quoted_rate=$3,quote_until=$4 WHERE id=$1 RETURNING *`,[p.id,hold,q.rate,q.valid_until]);
      return saved.rows[0];
    });
  }

  async function finish(id) {
    return transaction(pool,async db=>{
      const {rows:[p]} = await db.query('SELECT * FROM smoke_limen_payments WHERE id=$1 FOR UPDATE',[id]);
      await finalize(db,p,cashbackBySpend);
    });
  }
  async function releaseHold(db,p) {
    if (p.held_bonus) await db.query('UPDATE users SET bonus_balance=bonus_balance+$2,updated_at=now() WHERE telegram_id=$1',
      [p.telegram_id,p.held_bonus]);
  }

  async function sync(p) {
    if (p.state === 'paid' && !p.test && !p.order_id) {
      await finish(p.id);
    } else if (p.state === 'creating' || p.state === 'pending') {
      const lease = randomUUID();
      const claimed = await one(`UPDATE smoke_limen_payments SET lease=$2,lease_until=now()+interval '45 seconds',attempts=attempts+1,checked_at=now()
        WHERE id=$1 AND state IN ('creating','pending') AND (lease_until IS NULL OR lease_until<now()) RETURNING *`,[p.id,lease]);
      if (claimed) {
        let remote;
        try {
          remote = await provider.sync(claimed);
        } catch(error) {
          const code = codeOf(error);
          // Only a definitive rejection of the first POST is safe to cancel.
          // Uncertain requests are replayed with the same body and idempotency key.
          const refused = claimed.attempts === 1 && !claimed.provider_id &&
            /^LIMENTHAI_HTTP_4\d\d_(INVALID_REQUEST|INVALID_API_KEY|IP_NOT_ALLOWED|PARTNER_DISABLED|DAILY_LIMIT_EXCEEDED|AMOUNT_TOO_SMALL|AMOUNT_TOO_LARGE|PAYER_PHONE_REQUIRED)$/.test(code);
          await transaction(pool, async db=>{
            const saved = await db.query(`UPDATE smoke_limen_payments SET lease=NULL,lease_until=NULL,last_error=$3,
              state=CASE WHEN $4 THEN 'declined' ELSE state END,held_bonus=CASE WHEN $4 THEN 0 ELSE held_bonus END,
              payer_phone=CASE WHEN $4 THEN NULL ELSE payer_phone END WHERE id=$1 AND lease=$2`,[p.id,lease,code,refused]);
            if (refused && saved.rowCount) await releaseHold(db,claimed);
          });
          throw error;
        }
        const saved = await transaction(pool,async db=>{
          const closed = ['expired','declined'].includes(remote.status);
          const result = await db.query(`UPDATE smoke_limen_payments SET provider_id=$3,provider_rate=$4,amount_rub=$5,
              state=$6,payment_url=$7,expires_at=$8,paid_at=$9,last_error=$10,lease=NULL,lease_until=NULL,
              payer_phone=NULL,held_bonus=CASE WHEN $11 THEN 0 ELSE held_bonus END
              WHERE id=$1 AND lease=$2 RETURNING *`,[p.id,lease,remote.order_id,remote.rate,remote.amount_rub,
            remote.status,remote.status==='pending'?remote.payment_url:null,remote.expires_at,remote.paid_at,remote.linkError,closed]);
          if (closed && result.rowCount) await releaseHold(db,claimed);
          return result.rows[0];
        });
        // A database interruption at this point leaves a paid row for the worker.
        if (saved?.state === 'paid' && !saved.test) await finish(saved.id);
      }
    }
    return owned(p.telegram_id,p.id,p.test);
  }

  const requests = new Map();
  function checkLimit(owner) {
    const now = Date.now();
    let prior = requests.get(owner);
    if (!prior || prior.until <= now) requests.set(owner,prior={until:now+60000,count:0});
    if (++prior.count > 20) fail('TOO_MANY_REQUESTS');
  }
  async function handler(req,res) {
    try {
      if (!req.is('application/json')) fail('INVALID_REQUEST');
      const owner = String(req.telegramUser.id);
      checkLimit(owner);
      const {test} = provider.config();
      const body = req.body || {};
      let p;
      if (body.action === 'resume') p = await active(owner,test);
      else if (body.action === 'quote') p = await quote(owner,body,test);
      else {
        if (!['pay','status'].includes(body.action) || typeof body.paymentId !== 'string' ||
            !idFormat.test(body.paymentId)) fail('INVALID_REQUEST');
        p = await owned(owner,body.paymentId,test);
        if (body.action === 'pay') {
          if (typeof body.acceptedRub !== 'string' || !rubFormat.test(body.acceptedRub)) fail('PRICE_CHANGED');
          p = await start(p,body.acceptedRub);
        }
        p = await sync(p);
      }
      return res.json({ok:true,payment:await describe(p)});
    } catch (error) {
      const code = codeOf(error);
      const status = code==='NOT_FOUND'?404:code==='TOO_MANY_REQUESTS'?429:
        ['PRICE_CHANGED','TOTAL_CHANGED','ALREADY_PENDING','INVALID_BONUS'].includes(code)?409:
        code==='BOT_QUEUE_UNAVAILABLE'?503:messages[code]?400:503;
      console.warn('[LimenThai]',code);
      return res.status(status).json({ok:false,code,error:messages[code] || provider.errorMessage(code)});
    }
  }
  let busy=false, cleanupAfter=0;
  async function reconcile() {
    if (busy) return;
    busy = true;
    try {
      for (const [owner,rate] of requests) if (rate.until <= Date.now()) requests.delete(owner);
      if (!available()) return;
      if (Date.now() >= cleanupAfter) {
        await pool.query("DELETE FROM smoke_limen_payments WHERE state='new' AND created_at<now()-interval '1 day'");
        cleanupAfter=Date.now()+3600000;
      }
      const {rows} = await pool.query(`SELECT * FROM smoke_limen_payments WHERE test=$1 AND ${openPayment}
        AND (lease_until IS NULL OR lease_until<now())
        AND (checked_at IS NULL OR checked_at<now()-interval '25 seconds')
        ORDER BY checked_at NULLS FIRST LIMIT 20`,[provider.config().test]);
      for(let i=0; i<rows.length; i+=4) {
        await Promise.all(rows.slice(i,i+4).map(async p=>{
          try { await sync(p); }
          catch(error) {
            console.warn('[LimenThai] retry',p.id,codeOf(error));
            await pool.query('UPDATE smoke_limen_payments SET checked_at=now() WHERE id=$1 AND state=\'paid\' AND order_id IS NULL',[p.id]);
          }
        }));
      }
    } catch(error) { console.warn('[LimenThai] reconciliation',codeOf(error)); }
    finally { busy=false; }
  }
  function available() { try { provider.config(); return true; } catch { return false; } }
  return {handler,available,ensureSchema:()=>pool.query(schema),reconcile};
}
module.exports = { createPayments };
