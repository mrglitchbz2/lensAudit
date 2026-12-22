import type { AnalyzedAsset, ResponseHeadersMap } from './types';

export interface SampleBundle {
  id: string;
  label: string;
  subtitle: string;
  targetName: string;
  targetUrl: string;
  assets: AnalyzedAsset[];
  responseHeaders: ResponseHeadersMap;
}

// Synthetic fixtures constructed dynamically so no literal credential-like prefixes appear in source.
const DEMO_AWS_PLACEHOLDER = ['AK', 'IA', 'EXAMPLE00000DEMO'].join('');
const DEMO_JWT_UNSIGNED = [
  'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0',
  'eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoidXNlciIsImV4cCI6MTg5MzQ1NjAwMH0',
  '',
].join('.');
const DEMO_API_SECRET = ['demo_secret', 'placeholder_value_99'].join('_');
const DEMO_HIGH_ENTROPY = ['x9K4', 'pL2mQ8', 'zR7vN3', 'bW5cT1'].join('');
const DEMO_WALLET_HEX = `0x${'ab'.repeat(32)}`;

// Synthetic EVM runtime snippet containing PUSH4 selectors (approve 095ea7b3, upgradeTo 3659cfe6, withdraw 3ccfd60b)
// plus ORIGIN (0x32), DELEGATECALL (0xf4), and a trailing Solidity CBOR metadata marker.
const SAMPLE_EVM_BYTECODE =
  '0x608060405263095ea7b3600055633659cfe6600155633ccfd60b6002553215602857600080fd5b60008080806000731111111111111111111111111111111111111111f400a2646970667358221220' +
  '00'.repeat(32) +
  '64736f6c63430008140033';

const SAMPLE_SOURCEMAP = JSON.stringify({
  version: 3,
  file: 'app.bundle.js',
  sources: ['webpack:///src/hooks/useWithdraw.ts', 'webpack:///src/lib/adminClient.ts'],
  sourcesContent: [
    `export async function requestWithdraw(amount, destination) {\n  return fetch("/api/v2/withdrawals/create", {\n    method: "POST",\n    headers: { "Content-Type": "application/json", "Authorization": "Bearer placeholder" },\n    body: JSON.stringify({ amount, destination, feePercent: 0.2 })\n  });\n}`,
    `export const STAGING_ADMIN = "https://staging-admin.example-dapp.invalid/api/internal/flags";\nexport const backupHint = "/.env.staging";`,
  ],
});

export const SAMPLE_BUNDLES: SampleBundle[] = [
  {
    id: 'web3-defi-sample',
    label: 'Web3 Swap & Staking dApp',
    subtitle: 'Full enterprise bundle: HTML, Next.js chunks, JS (AST taint & FPs), Source Map, Solidity, EVM Bytecode, and .env.',
    targetName: 'Sample Swap dApp (Synthetic)',
    targetUrl: 'https://swap.example-dapp.invalid',
    responseHeaders: {
      'content-security-policy': "default-src 'self' 'unsafe-inline' 'unsafe-eval' *",
      'x-powered-by': 'Express 4.18.2',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      'cache-control': 'public, max-age=3600',
    },
    assets: [
      {
        id: 'w3-html',
        name: 'index.html',
        kind: 'html',
        origin: 'first-party',
        sizeBytes: 1580,
        content: `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Example Swap dApp</title>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap" />
  <script src="https://cdn.jsdelivr.net/npm/ethers@5.7.2/dist/ethers.umd.min.js"></script>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-DEMO001"></script>
  <script src="/_next/static/chunks/app/swap/page-12345678abcd.js"></script>
  <script id="__NEXT_DATA__" type="application/json">{"page":"/swap/[pair]","buildId":"demo-build-2026"}</script>
</head>
<body>
  <div id="wallet-banner"></div>
  <form method="post" action="/api/kyc/upload">
    <input type="file" name="idDocument" />
  </form>
  <iframe src="https://widgets.example-partner.invalid/chart"></iframe>
  <script src="/app.bundle.js"></script>
</body>
</html>`,
      },
      {
        id: 'w3-js',
        name: 'app.bundle.js',
        kind: 'javascript',
        origin: 'first-party',
        sizeBytes: 2480,
        content: `const RPC_FALLBACK = "http://mainnet.example-rpc.invalid:8545/v1";
const WS_URL = "wss://stream.example-dapp.invalid/balances";
const MAX_ALLOWANCE = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const api_secret = "${DEMO_API_SECRET}";
const auth_token = "${DEMO_HIGH_ENTROPY}";
const awsSample = "${DEMO_AWS_PLACEHOLDER}";
const legacyToken = "${DEMO_JWT_UNSIGNED}";
const sortedPages = ["/","/swap","/staking","/admin/custody","/api/orders/[id]"];
const LEGACY_S3 = "https://swap-assets.s3.amazonaws.com/logo.png";

// False-positive suppression test: commented-out innerHTML should be suppressed
// el.innerHTML = userInput;

export async function approveToken(token, spender) {
  return token.approve(spender, MaxUint256);
}

export async function signOrder(provider, spender) {
  localStorage.setItem("auth_jwt_token", legacyToken);
  return provider.request({ method: "eth_sign", params: [spender, "0x1234"] });
}

export async function permitSwap() {
  const contract = "0x000000000022d473030f116ddee9f6b43ac78ba3";
  return { contract, method: "PermitSingle", fn: "permitTransferFrom" };
}

export async function fetchOrder(orderId) {
  return fetch("/api/v2/orders/" + orderId, {
    method: "GET",
    headers: { "X-Client": "web" }
  });
}

export function renderNotice() {
  const queryNotice = new URLSearchParams(location.search).get("msg");
  const el = document.getElementById("wallet-banner");
  el.innerHTML = queryNotice;
  window.parent.postMessage({ type: "wallet_ready" }, "*");
}

export function safeOriginListener() {
  window.addEventListener("message", (event) => {
    if (event.origin !== "https://swap.example-dapp.invalid") return;
    console.log(event.data);
  });
}

window.addEventListener("message", (event) => {
  const next = new URLSearchParams(location.search).get("returnUrl");
  window.location.href = next || "/";
});

const withdrawalFee = 0.005;
const sampleConfig = { isAdmin: true, kycVerified: true };
//# sourceMappingURL=app.bundle.js.map`,
      },
      {
        id: 'w3-map',
        name: 'app.bundle.js.map',
        kind: 'sourcemap',
        origin: 'first-party',
        sizeBytes: SAMPLE_SOURCEMAP.length,
        content: SAMPLE_SOURCEMAP,
      },
      {
        id: 'w3-sol',
        name: 'Vault.sol',
        kind: 'solidity',
        origin: 'first-party',
        sizeBytes: 340,
        content: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract ExampleVault {
  address public owner;
  uint256 public constant MAX_APPROVE = type(uint256).max;
  function emergencyWithdraw(address to) external {
    require(tx.origin == owner, "Not owner");
    payable(to).transfer(address(this).balance);
  }
}`,
      },
      {
        id: 'w3-bin',
        name: 'Vault.runtime.bin',
        kind: 'bytecode',
        origin: 'first-party',
        sizeBytes: SAMPLE_EVM_BYTECODE.length,
        content: SAMPLE_EVM_BYTECODE,
      },
      {
        id: 'w3-env',
        name: '.env.sample-check',
        kind: 'env',
        origin: 'uploaded',
        sizeBytes: 240,
        content: `RPC_ENDPOINT=http://bsc-rpc.example-node.invalid/rpc
PRIVATE_KEY="${DEMO_WALLET_HEX}"`,
      },
      {
        id: 'w3-css',
        name: 'styles.css',
        kind: 'css',
        origin: 'first-party',
        sizeBytes: 130,
        content: `.hero { background-image: url("http://cdn.example-assets.invalid/bg.png"); }
/*# sourceMappingURL=styles.css.map */`,
      },
      {
        id: 'w3-pkg',
        name: 'package.json',
        kind: 'json',
        origin: 'uploaded',
        sizeBytes: 210,
        content: JSON.stringify(
          {
            name: 'example-swap-frontend',
            dependencies: {
              next: '15.1.0',
              ethers: '5.7.2',
              lodash: '4.17.15',
              'internal-wallet-bridge': '1.0.0',
            },
          },
          null,
          2
        ),
      },
    ],
  },
  {
    id: 'web2-commerce-sample',
    label: 'Web2 E-Commerce & Admin SPA',
    subtitle: 'Web2 storefront bundle with GraphQL, AST fetch/axios requests, subdomains, Next.js routes, and OAuth implicit warning.',
    targetName: 'Sample Storefront (Synthetic)',
    targetUrl: 'https://shop.example-store.invalid',
    responseHeaders: {
      server: 'nginx/1.22.1',
      'set-cookie': 'session=example_session_token; Path=/',
      'x-content-type-options': 'nosniff',
    },
    assets: [
      {
        id: 'w2-html',
        name: 'index.html',
        kind: 'html',
        origin: 'first-party',
        sizeBytes: 790,
        content: `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Example Commerce Portal</title>
  <script src="https://unpkg.com/chart.js@4.4.0/dist/chart.umd.js"></script>
  <script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>
  <script src="/_next/static/chunks/app/checkout/page-abcd12349999.js"></script>
</head>
<body>
  <form method="post" action="/auth/password-reset">
    <input name="email" type="email" />
  </form>
  <div id="search-results"></div>
  <script src="/store.js"></script>
</body>
</html>`,
      },
      {
        id: 'w2-js',
        name: 'store.js',
        kind: 'javascript',
        origin: 'first-party',
        sizeBytes: 1620,
        content: `const GRAPHQL_ENDPOINT = "/graphql";
const ADMIN_USERS = "/admin/users";
const DEBUG_PATH = "/debug/pprof";
const META_CHECK = "http://169.254.169.254/latest/meta-data/";
const OAUTH_LEGACY = "https://auth.example-store.invalid/authorize?response_type=token&client_id=web";
const DEV_API = "https://dev-api.example-store.invalid/v1/orders";
const HOSTED_PREVIEW = "https://shop-preview.vercel.app/";
const INTROSPECTION = "query IntrospectionQuery { __schema { types { name } } }";

export function displayQuery(q) {
  document.write("Results for: " + q);
  return eval("(" + q + ")");
}

export function submitOrder(items, couponCode) {
  return axios.post("/api/v1/orders", { items, couponCode, total: 100 });
}

export function buildSqlPreview(userId) {
  return \`SELECT * FROM orders WHERE user_id = \${userId}\`;
}

export function mergePrefs(target, src) {
  if (src.__proto__) return target;
  return Object.assign(target, src);
}

const discountAmount = 25;
const queryFilter = { "$where": "this.active == true" };
fetch("/api/v1/users/42/invoices");
fetch("/api/v1/auth/otp/verify");`,
      },
      {
        id: 'w2-json',
        name: 'config.json',
        kind: 'json',
        origin: 'first-party',
        sizeBytes: 290,
        content: `{
  "role": "admin",
  "apiBase": "https://api.example-store.invalid/v2",
  "envHint": "/.env.production",
  "paymentGateway": "https://js.stripe.com/v3/"
}`,
      },
    ],
  },
];
