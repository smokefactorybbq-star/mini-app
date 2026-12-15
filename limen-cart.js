'use strict';

const fs = require('node:fs');
const path = require('node:path');

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Read the Mini App's own static menu once. Accept only data literals, never
// execute page scripts. Unsupported syntax or incomplete pricing fails closed.
function loadMenu() {
  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  function literal(key) {
    const match = html.match(new RegExp('^[ \\t]*const ' + key + '\\s*=\\s*([\\s\\S]*?);[ \\t]*$', 'm'));
    if (!match) throw new Error('Missing menu constant ' + key);
    // Keep double-quoted strings intact when quoting bare keys, converting
    // simple single-quoted strings and dropping trailing commas.
    const json = match[1].replace(/"(?:[^"\\]|\\.)*"|'([^'\\\r\n]*)'|([A-Za-z_]\w*)(?=\s*:)|,(?=\s*[\]}])/g,
      (token, single, bare) => token.startsWith('"') ? token : token === ',' ? '' : JSON.stringify(single ?? bare));
    return JSON.parse(json);
  }

  const categories = literal('CATEGORIES');
  const variants = literal('SIZE_VARIANTS');
  const fees = literal('DELIVERY_FEES');
  const surcharge = literal('NY_DELIVERY_SURCHARGE');
  const ny = literal('NY_CATEGORY');
  const salads = literal('SALAD_NAMES');
  const bundle = literal('SALAD_BUNDLE');
  const bundlePrice = literal('SALAD_BUNDLE_PRICE');
  const dishes = new Map();
  const validPrice = price => Number.isSafeInteger(price) && price > 0;
  if (!record(categories) || !record(variants) || !record(fees) || !Number.isSafeInteger(surcharge) || surcharge < 0 ||
      !Object.values(fees).every(fee => Number.isSafeInteger(fee) && fee >= 0)) {
    throw new Error('Invalid menu or delivery fees');
  }
  for (const [category, rows] of Object.entries(categories)) {
    for (const {name, price, img} of rows) {
      function add(key, amount) {
        if (!name || typeof name !== 'string' || !validPrice(amount) || !img?.startsWith('/images/') || dishes.has(key)) {
          throw new Error('Invalid or duplicate menu entry ' + key);
        }
        dishes.set(key, {price: amount, img, holiday: category === ny});
      }
      if (Object.hasOwn(variants, name)) {
        for (const size of ['Standart', 'XXL']) add(name + ' (' + size + ')', variants[name][size]);
      } else {
        add(name, price);
      }
    }
  }
  if (!Array.isArray(salads) || salads.length !== 3 || new Set(salads).size !== 3 ||
      !salads.every(name => dishes.get(name)?.holiday) || !validPrice(bundlePrice) ||
      !bundle || typeof bundle !== 'string' || dishes.has(bundle)) {
    throw new Error('Invalid salad offer');
  }
  return {dishes, fees, surcharge, salads, bundle, bundlePrice};
}

const {dishes, fees, surcharge, salads, bundle, bundlePrice} = loadMenu();

function priceCart(cart) {
  if (!record(cart)) throw new Error('INVALID_CART');
  const rows = new Map();
  let holiday = false;
  for (const [name, item] of Object.entries(cart)) {
    const dish = dishes.get(name);
    if (!dish || !record(item) || !Number.isInteger(item.qty) || item.qty < 1 || item.qty > 50) {
      throw new Error('INVALID_CART');
    }
    if (item.price !== dish.price) throw new Error('TOTAL_CHANGED');
    holiday ||= dish.holiday;
    rows.set(name, {name, qty: item.qty, price: dish.price, img: dish.img});
  }
  if (!rows.size) throw new Error('INVALID_CART');

  // The UI sends individual salads, including when the "all 3" button was
  // used. Group complete trios exactly once, keeping any extra portions.
  const sets = Math.min(...salads.map(name => rows.get(name)?.qty ?? 0));
  if (sets) {
    for (const name of salads) {
      const row = rows.get(name);
      row.qty -= sets;
      if (!row.qty) rows.delete(name);
    }
    rows.set(bundle, {name: bundle, qty: sets, price: bundlePrice, img: dishes.get(salads[0]).img});
  }
  const items = Array.from(rows.values());
  return {items, holiday, itemsTotal: items.reduce((sum, row) => sum + row.qty * row.price, 0)};
}

const HOUR = 3600000;
function validTime({holiday, orderDate, orderTime, orderWhen}) {
  const now = Date.now();
  if (typeof orderTime !== 'string') return false;
  if (holiday) {
    return orderWhen === 'scheduled' && ['2026-12-30', '2026-12-31'].includes(orderDate) &&
      /^(?:(?:1[6-9]|2[01]):(?:00|15|30|45)|22:00)$/.test(orderTime) &&
      Date.parse(orderDate + 'T' + orderTime + ':00+07:00') > now;
  }
  // Phuket is UTC+7 year-round. The ordinary menu allows after-hours
  // requests for manager confirmation, with a one-hour lead for timed orders.
  if (orderDate !== new Date(now + 7 * HOUR).toISOString().slice(0, 10)) return false;
  if (orderWhen === 'asap') return orderTime === '';
  return orderWhen === 'scheduled' && /^(?:1\d|2[0-2]):(?:00|15|30|45)$/.test(orderTime) &&
    Date.parse(orderDate + 'T' + orderTime + ':00+07:00') >= now + HOUR;
}

function text(value, max, required = true) {
  if (typeof value !== 'string' || !value.isWellFormed() || value.includes('\0') ||
      value.length > max || (required && !value.trim())) throw new Error('INVALID_CART');
  return value.trim();
}

function deliveryFeeForDistrict(district, holiday) {
  if (typeof district !== 'string' || !Object.hasOwn(fees, district)) throw new Error('INVALID_CART');
  return fees[district] + (holiday ? surcharge : 0);
}

function fulfillment(body, holiday) {
  const {fulfillmentType, deliveryDistrict} = body;
  if (fulfillmentType === 'PICKUP' && deliveryDistrict === 'PICKUP') {
    return {fulfillmentType, deliveryDistrict, delivery: 0, location: null,
      address: 'Самовывоз Smoke Factory BBQ', address_plain: 'Самовывоз'};
  }
  if (fulfillmentType !== 'DELIVERY') throw new Error('INVALID_CART');
  const delivery = deliveryFeeForDistrict(deliveryDistrict, holiday);
  const address_plain = text(body.address_plain, 500);
  let location = null;
  let address = 'https://www.google.com/maps/search/?api=1&query=' + encodeURIComponent(address_plain);
  if (body.location != null) {
    const {lat, lng} = body.location;
    if (!Number.isFinite(lat) || Math.abs(lat) > 90 || !Number.isFinite(lng) || Math.abs(lng) > 180) {
      throw new Error('INVALID_CART');
    }
    location = {lat, lng};
    address = 'https://maps.google.com/?q=' + lat + ',' + lng;
  }
  return {fulfillmentType, deliveryDistrict, delivery, location, address, address_plain};
}

function normalizeOrder(body, payerPhone) {
  if (!record(body)) throw new Error('INVALID_CART');
  const {orderRequestId, phone, orderDate, orderTime, orderWhen, bonusRequested = 0} = body;
  if (typeof orderRequestId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(orderRequestId)) throw new Error('INVALID_CART');
  payerPhone = typeof payerPhone === 'string' ? payerPhone.replace(/[ ()-]/g, '') : '';
  if (typeof phone !== 'string' || !/^\+66\d{9,10}$/.test(phone) || !/^\+[1-9]\d{7,14}$/.test(payerPhone)) {
    throw new Error('INVALID_PHONE');
  }
  const {items, itemsTotal, holiday} = priceCart(body.items);
  const destination = fulfillment(body, holiday);
  if (!Number.isInteger(bonusRequested) || bonusRequested < 0 || bonusRequested > Math.floor(itemsTotal / 5)) {
    throw new Error('INVALID_BONUS');
  }
  const total = itemsTotal + destination.delivery - bonusRequested;
  if (body.itemsTotal !== itemsTotal || body.delivery !== destination.delivery || body.total !== total) {
    throw new Error('TOTAL_CHANGED');
  }
  const order = {orderRequestId, items, itemsTotal, ...destination, bonusRequested, total,
    phone, name: text(body.name, 120), orderDate, orderTime, orderWhen,
    comment: text(body.comment ?? '', 1000, false), payerPhone, holiday};
  if (!validTime(order)) throw new Error('INVALID_SCHEDULE');
  return order;
}

module.exports = {normalizeOrder, validTime, deliveryFeeForDistrict};
