const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { generateKeyPair, signPayload, verifySignature } = require('./crypto');

const app = express();
app.use(express.json());
app.use(express.static('public'));

// In-memory stores (prototype)
const brands = new Map();   // brandId -> { name, domain, publicKey, secretKey, registeredAt }
const links = new Map();    // linkId  -> { brandId, url, shortUrl, signature, payload, createdAt }

// ─── Brand Registration ───────────────────────────────────────────────

app.post('/api/brands/register', (req, res) => {
  const { name, domain } = req.body;
  if (!name || !domain) {
    return res.status(400).json({ error: 'name and domain are required' });
  }

  const brandId = uuidv4();
  const keyPair = generateKeyPair();

  brands.set(brandId, {
    name,
    domain,
    publicKey: keyPair.publicKey,
    secretKey: keyPair.secretKey,
    registeredAt: new Date().toISOString(),
  });

  res.json({
    brandId,
    name,
    domain,
    publicKey: keyPair.publicKey,
    registeredAt: brands.get(brandId).registeredAt,
    // secretKey is returned once at registration (like an API key)
    // In production, brand would hold this; Bitly would only store the public key
    apiSecret: keyPair.secretKey,
  });
});

// ─── Create Signed Link ──────────────────────────────────────────────

app.post('/api/links/create', (req, res) => {
  const { brandId, url, title } = req.body;
  if (!brandId || !url) {
    return res.status(400).json({ error: 'brandId and url are required' });
  }

  const brand = brands.get(brandId);
  if (!brand) {
    return res.status(404).json({ error: 'Brand not found' });
  }

  const linkId = uuidv4().slice(0, 8);
  const shortUrl = `bit.ly/${linkId}`;
  const createdAt = new Date().toISOString();

  // The payload that gets signed — canonical fields only
  const payload = {
    linkId,
    brandId,
    brandName: brand.name,
    brandDomain: brand.domain,
    url,
    shortUrl,
    createdAt,
  };

  const signature = signPayload(payload, brand.secretKey);

  links.set(linkId, {
    brandId,
    url,
    title: title || url,
    shortUrl,
    signature,
    payload,
    createdAt,
  });

  res.json({
    linkId,
    shortUrl,
    signature,
    payload,
    createdAt,
  });
});

// ─── Public Verification ─────────────────────────────────────────────

app.get('/api/verify/:linkId', (req, res) => {
  const { linkId } = req.params;
  const link = links.get(linkId);

  if (!link) {
    return res.json({
      verified: false,
      reason: 'Link not found in registry',
      linkId,
    });
  }

  const brand = brands.get(link.brandId);
  if (!brand) {
    return res.json({
      verified: false,
      reason: 'Brand no longer registered',
      linkId,
    });
  }

  const isValid = verifySignature(link.payload, link.signature, brand.publicKey);

  res.json({
    verified: isValid,
    linkId,
    brand: {
      name: brand.name,
      domain: brand.domain,
      publicKey: brand.publicKey,
    },
    link: {
      url: link.url,
      shortUrl: link.shortUrl,
      createdAt: link.createdAt,
    },
    signature: link.signature,
    ...(isValid ? {} : { reason: 'Signature verification failed' }),
  });
});

// ─── Verify with tampered payload (demo endpoint) ────────────────────

app.post('/api/verify/tampered', (req, res) => {
  const { linkId, tamperedUrl } = req.body;
  const link = links.get(linkId);

  if (!link) {
    return res.json({ verified: false, reason: 'Link not found' });
  }

  const brand = brands.get(link.brandId);
  if (!brand) {
    return res.json({ verified: false, reason: 'Brand not found' });
  }

  // Build a tampered payload — same as original but with altered URL
  const tamperedPayload = { ...link.payload, url: tamperedUrl };
  const isValid = verifySignature(tamperedPayload, link.signature, brand.publicKey);

  res.json({
    verified: isValid,
    reason: isValid ? 'Signature valid' : 'Signature mismatch — content was tampered with',
    original: link.payload.url,
    tampered: tamperedUrl,
  });
});

// ─── List (for demo UI) ──────────────────────────────────────────────

app.get('/api/brands', (req, res) => {
  const list = [];
  brands.forEach((b, id) => {
    list.push({ brandId: id, name: b.name, domain: b.domain, publicKey: b.publicKey, registeredAt: b.registeredAt });
  });
  res.json(list);
});

app.get('/api/links', (req, res) => {
  const list = [];
  links.forEach((l, id) => {
    const brand = brands.get(l.brandId);
    list.push({
      linkId: id,
      title: l.title,
      url: l.url,
      shortUrl: l.shortUrl,
      brandName: brand?.name,
      createdAt: l.createdAt,
    });
  });
  res.json(list);
});

// ─── Start ───────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3141;
app.listen(PORT, () => {
  console.log(`Bitly Verified Links API running on http://localhost:${PORT}`);
});
