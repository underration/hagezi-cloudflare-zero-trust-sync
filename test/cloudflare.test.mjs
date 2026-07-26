import assert from "node:assert/strict";
import test from "node:test";
import { CloudflareApiError, CloudflareClient } from "../src/cloudflare.mjs";

function jsonResponse(payload, status = 200, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

test("paginates Cloudflare list responses", async () => {
  const calls = [];
  const client = new CloudflareClient({
    accountId: "account-id",
    apiToken: "secret-token",
    baseUrl: "https://api.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      if (url.includes("page=2")) {
        return jsonResponse({
          success: true,
          result: [{ id: "two", name: "two" }],
          result_info: { page: 2, per_page: 1, total_count: 2 },
        });
      }
      return jsonResponse({
        success: true,
        result: [{ id: "one", name: "one" }],
        result_info: { page: 1, per_page: 1, total_count: 2 },
      });
    },
  });

  const lists = await client.listGatewayLists();
  assert.deepEqual(
    lists.map((list) => list.id),
    ["one", "two"],
  );
  assert.equal(calls.length, 2);
  assert.equal(calls[0].options.headers.Authorization, "Bearer secret-token");
});

test("sends list updates with the documented PUT payload", async () => {
  let request;
  const client = new CloudflareClient({
    accountId: "account/id",
    apiToken: "token",
    baseUrl: "https://api.test",
    fetchImpl: async (url, options) => {
      request = { url, options };
      return jsonResponse({ success: true, result: { id: "list-id" } });
    },
  });

  await client.updateGatewayList("list/id", {
    name: "managed",
    items: [{ value: "example.com" }],
  });
  assert.equal(request.options.method, "PUT");
  assert.match(request.url, /accounts\/account%2Fid\/gateway\/lists\/list%2Fid$/);
  assert.deepEqual(JSON.parse(request.options.body), {
    name: "managed",
    items: [{ value: "example.com" }],
  });
});

test("surfaces Cloudflare API errors", async () => {
  const client = new CloudflareClient({
    accountId: "account-id",
    apiToken: "token",
    fetchImpl: async () =>
      jsonResponse({ success: false, errors: [{ code: 1001, message: "denied" }] }, 403),
  });

  await assert.rejects(
    () => client.listGatewayRules(),
    (error) =>
      error instanceof CloudflareApiError && error.status === 403 && /1001: denied/.test(error.message),
  );
});

test("verifies a prefixed user API token with the user endpoint", async () => {
  let requestedUrl;
  const client = new CloudflareClient({
    accountId: "account-id",
    apiToken: "cfut_example",
    baseUrl: "https://api.test",
    fetchImpl: async (url) => {
      requestedUrl = url;
      return jsonResponse({ success: true, result: { id: "token-id", status: "active" } });
    },
  });

  const result = await client.verifyApiToken();
  assert.equal(result.kind, "user");
  assert.equal(requestedUrl, "https://api.test/user/tokens/verify");
});

test("falls back to the account endpoint for an unprefixed account token", async () => {
  const urls = [];
  const client = new CloudflareClient({
    accountId: "account-id",
    apiToken: "old-unprefixed-token",
    baseUrl: "https://api.test",
    fetchImpl: async (url) => {
      urls.push(url);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({ success: false, errors: [{ code: 1000, message: "invalid" }] }, 401);
      }
      return jsonResponse({ success: true, result: { id: "token-id", status: "active" } });
    },
  });

  const result = await client.verifyApiToken();
  assert.equal(result.kind, "account");
  assert.deepEqual(urls, [
    "https://api.test/user/tokens/verify",
    "https://api.test/accounts/account-id/tokens/verify",
  ]);
});

test("explains a missing Zero Trust permission", async () => {
  const client = new CloudflareClient({
    accountId: "account-id",
    apiToken: "cfut_example",
    fetchImpl: async () =>
      jsonResponse(
        { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
        403,
      ),
  });

  await assert.rejects(
    () => client.verifyGatewayAccess(),
    /Grant Account > Zero Trust > Edit \(Zero Trust Write\)/,
  );
});
