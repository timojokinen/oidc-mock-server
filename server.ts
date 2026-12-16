import express from 'express';
import oidcMockServerMiddleware from './src/middleware';
import fs from 'fs';

const app = express();
const port = +(process.env.PORT || 3000);
const configFilePath = process.env.CONFIG_PATH || './server-config.json';
let config: any;

try {
  const configFileContent = fs.readFileSync(configFilePath, 'utf8');
  config = JSON.parse(configFileContent);
} catch (error) {
  console.error(`Error reading or parsing config file: ${error}`);
  process.exit(1);
}

const publicKey = process.env.PUBLIC_KEY_PEM?.replace(/\\n/g, '\n');
const privateKey = process.env.PRIVATE_KEY_PEM?.replace(/\\n/g, '\n');

const keys = typeof publicKey === 'string' && typeof privateKey === 'string' ? {
  publicKey,
  privateKey
} : undefined;

// Environment variables take precedence over the config file
const issuer =
  process.env.ISSUER ||
  (process.env.HOST && `${process.env.HOST}:${port}`) ||
  config.issuer ||
  `http://localhost:${port}`;
const publicUrl = process.env.PUBLIC_URL || config.publicUrl;

app.use(oidcMockServerMiddleware({ ...config, issuer, publicUrl, keys: keys ?? config.keys }));

app.listen(port, () => {
  console.log(`OIDC mock server listening on port ${port} (issuer: ${issuer})`);
});
