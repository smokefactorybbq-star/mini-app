'use strict';

// MealPoint's LimenThai THB_V1 contract. Credentials never leave this module
// except through the server-side config() function.
const BASE = 'https://api.limenthai.com/partner-api/v1';
const ORDER_ID = /^[a-zA-Z0-9_-]{1,128}$/;
const HTTP_CODES = new Set([
  'invalid_request', 'invalid_api_key', 'ip_not_allowed', 'partner_disabled',
  'order_not_found', 'daily_limit_exceeded', 'duplicate_partner_order_id',
  'rate_limited', 'payment_unavailable', 'amount_too_small', 'amount_too_large',
  'payer_phone_required'
]);
const ERROR_CODES = new Set([
  'LIMENTHAI_NOT_CONFIGURED', 'PAYMENT_MODE_MISMATCH', 'PRICE_CHANGED',
  'INVALID_TOTAL', 'INVALID_QUOTE', 'INVALID_DECIMAL', 'DECIMAL_PRECISION',
  'ORDER_MISMATCH', 'PAYMENT_MISMATCH', 'INVALID_PAID_AT', 'INVALID_PAYMENT_URL',
  'INCOMPLETE_PAYMENT_DETAILS', 'NOT_FOUND', 'LEGACY_PAYMENT', 'LEASE_LOST',
  'TOTAL_CHANGED', 'OLD_CONTRACT_REQUIRES_REVIEW', 'DATABASE_MIGRATION_REQUIRED',
  'LIMENTHAI_TIMEOUT', 'PROVIDER_UNAVAILABLE'
]);

function config() {
  const key = (process.env.LIMENTHAI_API_KEY || '').trim();
  if (process.env.LIMENTHAI_ENABLED !== 'true' || !/^lt_(test|live)_\S+$/.test(key)) {
    throw new Error('LIMENTHAI_NOT_CONFIGURED');
  }
  return { key, test: key.startsWith('lt_test_') };
}

// Never forward raw responses, payment links, request headers or contact data
// through error messages, even when the provider sends an unexpected error.
function safeError(error) {
  const code = error?.message;
  if (ERROR_CODES.has(code)) return code;
  const http = typeof code === 'string' && /^LIMENTHAI_HTTP_[1-5]\d{2}_([A-Z_]+)$/.exec(code);
  if (http && (http[1] === 'UNKNOWN' || HTTP_CODES.has(http[1].toLowerCase()))) return code;
  if (error?.code === '42P01' || error?.code === '42703') return 'DATABASE_MIGRATION_REQUIRED';
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') return 'LIMENTHAI_TIMEOUT';
  return 'PROVIDER_UNAVAILABLE';
}

function errorMessage(code) {
  const value = safeError({ message: code });
  if (value === 'PRICE_CHANGED') return 'Курс изменился. Обновите сумму и нажмите «Оплатить» ещё раз.';
  if (value.includes('_401_') || value.endsWith('_INVALID_API_KEY')) return 'LimenThai отклонил API-ключ. Сообщите менеджеру.';
  if (value.endsWith('_IP_NOT_ALLOWED')) return 'LimenThai не разрешил доступ с адреса сервера. Сообщите менеджеру.';
  if (value.endsWith('_PARTNER_DISABLED')) return 'Приём платежей LimenThai для магазина приостановлен.';
  if (value.includes('_AMOUNT_TOO_') || value.endsWith('_DAILY_LIMIT_EXCEEDED')) return 'Сумма выходит за доступные лимиты LimenThai. Обратитесь к менеджеру.';
  if (value === 'LIMENTHAI_NOT_CONFIGURED' || value === 'PAYMENT_MODE_MISMATCH') return 'Оплата LimenThai не настроена для этого режима. Сообщите менеджеру.';
  if (value === 'DATABASE_MIGRATION_REQUIRED') return 'Не завершено обновление базы платежей. Сообщите менеджеру.';
  if (value.endsWith('_PAYER_PHONE_REQUIRED')) return 'LimenThai требует телефон плательщика. Обратитесь к менеджеру.';
  if (value === 'INVALID_PAYMENT_URL' || value === 'INCOMPLETE_PAYMENT_DETAILS') return 'Ссылка для оплаты недоступна. Обновите статус или свяжитесь с менеджером.';
  return 'Не удалось получить ответ об оплате. Повторите запрос позже. Если уже оплатили, не переводите деньги повторно.';
}

async function api(path, key, body) {
  try {
    const response = await fetch(BASE + path, {
      method: body ? 'POST' : 'GET',
      headers: {
        Authorization: 'Bearer ' + key,
        'Content-Type': 'application/json',
        ...(body ? { 'Idempotency-Key': body.partner_order_id } : {})
      },
      body: body ? JSON.stringify(body) : undefined,
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) {
      const data = await response.json().catch(() => null);
      const code = data?.error?.code;
      const reason = HTTP_CODES.has(code) ? code.toUpperCase() : 'UNKNOWN';
      throw new Error('LIMENTHAI_HTTP_' + response.status + '_' + reason);
    }
    return await response.json();
  } catch (error) {
    throw new Error(safeError(error));
  }
}

// Canonical decimal strings allow exact comparisons without floating-point
// rounding. The RUB amount comes from LimenThai, never from total * rate.
function decimal(value, scale) {
  if (typeof value !== 'string' || !/^\d{1,12}(\.\d{1,8})?$/.test(value)) throw new Error('INVALID_DECIMAL');
  const [whole, fraction = ''] = value.split('.');
  if (/[1-9]/.test(fraction.slice(scale))) throw new Error('DECIMAL_PRECISION');
  return whole.replace(/^0+(?=\d)/, '') + '.' + fraction.slice(0, scale).padEnd(scale, '0');
}

function thbAmount(total) {
  if (!Number.isSafeInteger(total) || total <= 0 || total > 999999999999) throw new Error('INVALID_TOTAL');
  return total + '.00';
}

function timestamp(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null;
}

function amounts(data, thb, code) {
  const rub = decimal(data.amount_rub, 2);
  const rate = decimal(data.rate, 8);
  if (decimal(data.amount_thb, 2) !== thb || rub === '0.00' || rate === '0.00000000') throw new Error(code);
  return { amount_thb: thb, amount_rub: rub, rate: data.rate };
}

async function quote(totalThb) {
  const { key } = config();
  const thb = thbAmount(totalThb);
  const data = await api('/quote?amount_thb=' + encodeURIComponent(thb), key);
  if (data?.unit !== 'RUB за 1 THB' || !timestamp(data.valid_until) || Date.parse(data.valid_until) <= Date.now()) {
    throw new Error('INVALID_QUOTE');
  }
  return { ...amounts(data, thb, 'INVALID_QUOTE'), valid_until: data.valid_until };
}

function paymentUrl(value, test = false) {
  if (typeof value !== 'string') throw new Error('INVALID_PAYMENT_URL');
  let url;
  try { url = new URL(value); } catch { throw new Error('INVALID_PAYMENT_URL'); }
  if (url.protocol !== 'https:' || url.port || url.username || url.password) throw new Error('INVALID_PAYMENT_URL');
  const sandbox = url.hostname === 'api.limenthai.com' && /^\/partner-api\/sandbox\/ord_[a-zA-Z0-9_-]+\/?$/.test(url.pathname);
  const hosts = new Set(['qr.nspk.ru']);
  for (const entry of (process.env.LIMENTHAI_PAYMENT_HOSTS || '').split(',')) {
    const host = entry.trim().toLowerCase();
    // Only explicitly named DNS hosts, never wildcards, ports, IPs or paths.
    if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) hosts.add(host);
  }
  if (sandbox ? test !== true : !hosts.has(url.hostname)) throw new Error('INVALID_PAYMENT_URL');
  return url.href;
}

async function sync(payment) {
  const { key, test } = config();
  if (payment.test !== test) throw new Error('PAYMENT_MODE_MISMATCH');
  const thb = thbAmount(payment.total_thb);
  const { partner_id, provider_id, payer_phone } = payment;
  if (typeof partner_id !== 'string' || !partner_id.trim() ||
      (provider_id != null && (typeof provider_id !== 'string' || !ORDER_ID.test(provider_id)))) {
    throw new Error('ORDER_MISMATCH');
  }
  // A timed-out POST can be retried with the same persisted body and key.
  // Once the provider ID is known we only read that order.
  const order = provider_id
    ? await api('/orders/' + encodeURIComponent(provider_id), key)
    : await api('/orders', key, {
        partner_order_id: partner_id,
        amount_thb: thb,
        ...(payer_phone ? { payer_phone } : {})
      });
  if (typeof order?.order_id !== 'string' || !ORDER_ID.test(order.order_id) ||
      order.partner_order_id !== partner_id || (provider_id && order.order_id !== provider_id)) {
    throw new Error('ORDER_MISMATCH');
  }
  const money = amounts(order, thb, 'PAYMENT_MISMATCH');
  if (!['pending', 'paid', 'expired', 'declined'].includes(order.status) ||
      order.settlement_currency !== 'THB' ||
      (payment.amount_rub != null && money.amount_rub !== decimal(payment.amount_rub, 2)) ||
      (payment.provider_rate != null && decimal(order.rate, 8) !== decimal(payment.provider_rate, 8))) {
    throw new Error('PAYMENT_MISMATCH');
  }
  const paid_at = order.status === 'paid' ? timestamp(order.paid_at) : null;
  if (order.status === 'paid' && !paid_at) throw new Error('INVALID_PAID_AT');

  // A missing/unsafe link must not discard the authenticated provider ID or
  // prevent reconciliation of a paid order. A GET can omit prior link details.
  const storedExpiry = provider_id ? payment.expires_at : null;
  const expires_at = timestamp(order.expires_at) ||
    timestamp(storedExpiry instanceof Date ? storedExpiry.toJSON() : storedExpiry);
  const link = order.payment_url ?? (provider_id ? payment.payment_url : null);
  let payment_url = null;
  let linkError = null;
  if (link) {
    try { payment_url = paymentUrl(link, test); }
    catch { linkError = 'INVALID_PAYMENT_URL'; }
  }
  if (order.status === 'pending' && (!expires_at || !payment_url)) {
    payment_url = null;
    linkError ||= 'INCOMPLETE_PAYMENT_DETAILS';
  }
  return { order_id: order.order_id, status: order.status, ...money, paid_at, expires_at, payment_url, linkError };
}

module.exports = { config, quote, sync, paymentUrl, safeError, errorMessage };
