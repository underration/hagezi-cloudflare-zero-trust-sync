import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { run } from "../src/cli.mjs";

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("an apply run creates domain lists and a DNS block policy", async (context) => {
  const directory = await mkdtemp(join(tmpdir(), "hagezi-sync-test-"));
  context.after(() => rm(directory, { recursive: true, force: true }));
  const allowlistFile = join(directory, "allowlist.txt");
  await writeFile(allowlistFile, "# empty\n", "utf8");

  const domains = Array.from({ length: 40 }, (_, index) => `d${index}.example${index}.com`);
  const source = `# Title: HaGeZi's Light DNS Blocklist
# Number of entries: ${domains.length}
# Version: integration-test
${domains.join("\n")}
`;
  const requests = [];
  const originalFetch = globalThis.fetch;
  const originalLog = console.log;
  console.log = () => {};
  globalThis.fetch = async (url, options = {}) => {
    requests.push({ url: String(url), options });
    if (String(url) === "https://source.test/light.txt") {
      return new Response(source, { status: 200 });
    }
    if (String(url).endsWith("/user/tokens/verify")) {
      return jsonResponse({ success: true, result: { id: "token-id", status: "active" } });
    }
    if (String(url).endsWith("/gateway") && options.method === "GET") {
      return jsonResponse({ success: true, result: { id: "account-id" } });
    }
    if (String(url).endsWith("/gateway/lists") && options.method === "GET") {
      return jsonResponse({
        success: true,
        result: [],
        result_info: { count: 0, page: 1, per_page: 20, total_count: 0 },
      });
    }
    if (String(url).endsWith("/gateway/lists") && options.method === "POST") {
      const body = JSON.parse(options.body);
      return jsonResponse({ success: true, result: { id: `${body.name}-id`, ...body } });
    }
    if (String(url).endsWith("/gateway/rules") && options.method === "GET") {
      return jsonResponse({
        success: true,
        result: [],
        result_info: { count: 0, page: 1, per_page: 20, total_count: 0 },
      });
    }
    if (String(url).endsWith("/gateway/rules") && options.method === "POST") {
      return jsonResponse({ success: true, result: { id: "rule-id" } });
    }
    throw new Error(`Unexpected request: ${options.method ?? "GET"} ${url}`);
  };
  context.after(() => {
    globalThis.fetch = originalFetch;
    console.log = originalLog;
  });

  await run({
    apply: true,
    allowLargeChange: false,
    sourceUrl: "https://source.test/light.txt",
    allowlistFile,
    bucketCount: 2,
    maxEntriesPerList: 1_000,
    minSourceEntries: 1,
    maxSourceEntries: 1_000,
    accountId: "account-id",
    apiToken: "token",
    accountLabel: "Example Cloudflare account",
  });

  const listCreates = requests.filter(
    (request) => request.url.endsWith("/gateway/lists") && request.options.method === "POST",
  );
  assert.equal(listCreates.length, 2);
  for (const request of listCreates) {
    const body = JSON.parse(request.options.body);
    assert.equal(body.type, "DOMAIN");
    assert.ok(body.items.length > 0);
    assert.ok(body.items.length <= 1_000);
  }

  const ruleCreate = requests.find(
    (request) => request.url.endsWith("/gateway/rules") && request.options.method === "POST",
  );
  const rule = JSON.parse(ruleCreate.options.body);
  assert.equal(rule.action, "block");
  assert.deepEqual(rule.filters, ["dns"]);
  assert.match(rule.traffic, /hagezi-light-00-id/);
  assert.match(rule.traffic, /hagezi-light-01-id/);
});
