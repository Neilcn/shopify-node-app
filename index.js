const dotenv = require('dotenv').config();
const express = require('express');
const app = express();
const crypto = require('crypto');
const nonce = require('nonce')();
const querystring = require('querystring');
const request = require('request-promise'); // "Request" library with Promise support
const cookie = require('cookie');

const apiKey = process.env.SHOPIFY_API_KEY;
const apiSecret = process.env.SHOPIFY_API_SECRET;
const scopes = 'write_products';
const forwardingAddress = "https://f08988426b89.ngrok.app"; // Replace this with your HTTPS Forwarding address

app.get('/', (req, res) => {
  res.send('Welcome to the Shopify App!');
});


// Proxy Judge.me reviews API securely
app.get('/judgeme/reviews', async (req, res) => {
  

  const shop_domain = process.env.JUDGEME_SHOP_DOMAIN;
  const api_token = process.env.JUDGEME_API_TOKEN;
  const query = { ...req.query, shop_domain, api_token };

  const apiUrl = `https://judge.me/api/v1/reviews`;
  const queryString = querystring.stringify(query);

  try {
    const response = await request.get(`${apiUrl}?${queryString}`);
    res.type('json').send(response);
  } catch (error) {
    res.status(error.statusCode || 500).send(error.error || 'Judge.me API error');
  }
});

app.get('/shopify', (req, res) => {
  const shop = req.query.shop;
  if (shop) {
    const state = nonce();
    const redirectUri = forwardingAddress + '/shopify/callback';
    const installUrl = 'https://' + shop +
      '/admin/oauth/authorize?client_id=' + apiKey +
      '&scope=' + scopes +
      '&state=' + state +
      '&redirect_uri=' + redirectUri;

    res.cookie('state', state, { sameSite: 'none', secure: true });
    res.redirect(installUrl);
  } else {
    return res.status(400).send('Missing shop parameter. Please add ?shop=your-development-shop.myshopify.com to your request');
  }
})

app.get('/shopify/callback', (req, res) => {
    const { shop, hmac, code, state } = req.query;
    const stateCookie = cookie.parse(req.headers.cookie).state;
    if (state !== stateCookie) {
      return res.status(403).send('Request origin cannot be verified');
    }
    if (shop && hmac && code) {
        const map = Object.assign({}, req.query);
        delete map['hmac'];
        const message = querystring.stringify(map);
        const generatedHash = crypto
          .createHmac('sha256', apiSecret)
          .update(message)
          .digest('hex');
        if (generatedHash !== hmac) {
          return res.status(400).send('HMAC validation failed');
        }
        const accessTokenRequestUrl = 'https://' + shop + '/admin/oauth/access_token';
        const accessTokenPayload = {
          client_id: apiKey,
          client_secret: apiSecret,
          code,
        };
        request.post(accessTokenRequestUrl, { json: accessTokenPayload })
          .then((accessTokenResponse) => {
            const accessToken = accessTokenResponse.access_token;
            const apiRequestUrl = 'https://' + shop + '/admin/api/2023-10/shop.json';
            const apiRequestHeaders = {
              'X-Shopify-Access-Token': accessToken,
            };
            request.get(apiRequestUrl, { headers: apiRequestHeaders })
              .then((apiResponse) => {
                const shopData = JSON.parse(apiResponse);
                res.send(`
  <html>
    <head>
      <title>Shopify App Installed</title>
      <style>
        body { font-family: Arial, sans-serif; background: #f9f9f9; padding: 2em; }
        .container { background: #fff; max-width: 600px; margin: 2em auto; border-radius: 10px; box-shadow: 0 2px 12px rgba(0,0,0,0.07); padding: 2em; text-align: center; }
        h1 { color: #5c6ac4; }
        .shop-info, .dev-info { margin-top: 1.5em; text-align: left; }
        .shop-info strong, .dev-info strong { color: #333; }
        .dev-info { background: #f4f6f8; border-radius: 8px; padding: 1em; font-size: 0.97em; }
        .dev-info code { background: #eaeaea; padding: 2px 6px; border-radius: 4px; }
      </style>
    </head>
    <body>
      <div class="container">
        <h1>App Installed!</h1>
        <div class="shop-info">
          <p><strong>Shop Name:</strong> ${shopData.shop.name}</p>
          <p><strong>Shop Domain:</strong> ${shopData.shop.myshopify_domain}</p>
          <p><strong>Email:</strong> ${shopData.shop.email}</p>
          <p><strong>Shop ID:</strong> ${shopData.shop.id}</p>
          <p><strong>Shop Plan:</strong> ${shopData.shop.plan_name}</p>
        </div>
        <div class="dev-info">
          <h3>Development Info</h3>
          <p><strong>API Endpoint Used:</strong><br>
            <code>https://${shop}/admin/api/2023-10/shop.json</code>
          </p>
          <p><strong>App Proxy Info:</strong><br>
            <strong>Proxy URL:</strong> <code>${forwardingAddress}/judgeme/reviews</code><br>
            <strong>Shopify Proxy Path:</strong> <code>/apps/judgeme-reviews</code>
          </p>
          <p><strong>App Scopes:</strong> <code>${scopes}</code></p>
          <p><strong>Environment:</strong> <code>${process.env.NODE_ENV || 'development'}</code></p>
        </div>
        <p style="margin-top:2em;">Thank you for installing the app.</p>
      </div>
    </body>
  </html>
    `);
              })
              .catch((error) => {
                res.status(error.statusCode).send(error.error);
              });
          })
          .catch((error) => {
            res.status(error.statusCode).send(error.error.error_description);
          });
    } else {
        res.status(400).send('Required parameters missing');
    }
});

app.listen(3000, () => {
  console.log('Example app listening on port 3000!');
});