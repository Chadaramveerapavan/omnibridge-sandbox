const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.post('/api/proxy', async (req, res) => {
  const { method, url, headers, body } = req.body;

  if (!url) {
    return res.status(400).json({ error: 'Target URL is required' });
  }

  const start = Date.now();
  try {
    const cleanHeaders = { ...(headers || {}) };
    delete cleanHeaders.host;
    delete cleanHeaders['content-length'];

    const options = {
      method: method || 'GET',
      headers: cleanHeaders
    };

    if (['POST', 'PUT', 'PATCH'].includes((method || '').toUpperCase()) && body !== undefined) {
      options.body = typeof body === 'string' ? body : JSON.stringify(body);
    }

    const snResponse = await fetch(url, options);
    const text = await snResponse.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }

    res.status(200).json({
      duration_ms: Date.now() - start,
      status: snResponse.status,
      statusText: snResponse.statusText,
      response: parsed
    });
  } catch (err) {
    res.status(502).json({
      duration_ms: Date.now() - start,
      status: 0,
      statusText: 'Proxy Request Failed',
      error: err.message
    });
  }
});

app.listen(PORT, () => {
  console.log(`OmniBridge running at http://localhost:${PORT}`);
});