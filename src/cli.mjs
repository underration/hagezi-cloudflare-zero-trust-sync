#!/usr/bin/env node

import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { CloudflareClient } from "./cloudflare.mjs";
import {
  bucketDomains,
  compressCoveredDomains,
  parseDomainList,
  sha256Lines,
} from "./domains.mjs";

const DEFAULT_SOURCE_URL =
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt";
const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));
const MANAGED_MARKER = "[managed:hagezi-light:v1]";
const BLOCK_POLICY_NAME = "HaGeZi Light - managed block";
const ALLOW_POLICY_NAME = "HaGeZi Light - managed allow";
const ALLOW_LIST_NAME = "hagezi-light-allow";
const ACCOUNT_LIST_LIMIT = 100;

function parseInteger(value, name, { min, max }) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

export function parseArgs(argv, env = process.env) {
  const options = {
    apply: false,
    allowLargeChange: false,
    sourceUrl: env.HAGEZI_SOURCE_URL ?? DEFAULT_SOURCE_URL,
    allowlistFile: resolve(env.HAGEZI_ALLOWLIST_FILE ?? `${PROJECT_ROOT}/allowlist.txt`),
    bucketCount: parseInteger(env.HAGEZI_BUCKET_COUNT ?? "64", "HAGEZI_BUCKET_COUNT", {
      min: 8,
      max: 98,
    }),
    maxEntriesPerList: 1_000,
    minSourceEntries: 50_000,
    maxSourceEntries: 200_000,
    accountId: env.CLOUDFLARE_ACCOUNT_ID,
    apiToken: env.CLOUDFLARE_API_TOKEN,
    accountLabel: env.CLOUDFLARE_ACCOUNT_LABEL ?? "Cloudflare account",
  };

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--apply") options.apply = true;
    else if (argument === "--dry-run") options.apply = false;
    else if (argument === "--allow-large-change") options.allowLargeChange = true;
    else if (argument === "--source") options.sourceUrl = argv[++index];
    else if (argument === "--allowlist") options.allowlistFile = resolve(argv[++index]);
    else if (argument === "--help" || argument === "-h") options.help = true;
    else throw new Error(`Unknown argument: ${argument}`);
  }

  return options;
}

function printHelp() {
  console.log(`Usage: node src/cli.mjs [options]

Options:
  --dry-run              Analyze and plan only (default)
  --apply                Apply lists and DNS policies to Cloudflare
  --allow-large-change   Permit a source-size change outside the safety window
  --source URL           Override the HaGeZi Light source URL
  --allowlist FILE       Override the local allowlist file
  -h, --help             Show this help`);
}

async function fetchTextWithRetry(url, attempts = 3) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const response = await fetch(url, {
        headers: { "User-Agent": "hagezi-cf-zero-trust-sync/1.0" },
        redirect: "follow",
        signal: AbortSignal.timeout(45_000),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status} ${response.statusText}`);
      return await response.text();
    } catch (error) {
      lastError = error;
      if (attempt + 1 < attempts) {
        await new Promise((resolveDelay) => setTimeout(resolveDelay, 500 * 2 ** attempt));
      }
    }
  }
  throw new Error(`Could not download ${url}: ${lastError?.message ?? "unknown error"}`);
}

function bucketListName(index) {
  return `hagezi-light-${String(index).padStart(2, "0")}`;
}

function descriptionHash(description = "") {
  return description.match(/\bsha256=([a-f0-9]{64})\b/)?.[1];
}

function descriptionBucketTotal(description = "") {
  const value = description.match(/\bbucket=\d+\/(\d+)\b/)?.[1];
  return value ? Number.parseInt(value, 10) : undefined;
}

function mapUniqueByName(resources, resourceType) {
  const mapped = new Map();
  for (const resource of resources) {
    if (mapped.has(resource.name)) {
      throw new Error(`Duplicate ${resourceType} name in Cloudflare: ${resource.name}`);
    }
    mapped.set(resource.name, resource);
  }
  return mapped;
}

function requireOwned(resource, resourceType) {
  if (resource && !resource.description?.includes(MANAGED_MARKER)) {
    throw new Error(
      `Refusing to overwrite unmanaged ${resourceType} with the same name: ${resource.name}`,
    );
  }
}

function buildDesiredLists(buckets, allowDomains, sourceVersion) {
  const lists = buckets.map((domains, index) => {
    const hash = sha256Lines(domains);
    return {
      kind: "bucket",
      name: bucketListName(index),
      values: domains,
      hash,
      description: `${MANAGED_MARKER} kind=bucket bucket=${String(index).padStart(2, "0")}/${buckets.length} count=${domains.length} sha256=${hash} source=${sourceVersion}`,
    };
  });

  if (allowDomains.length > 0) {
    const hash = sha256Lines(allowDomains);
    lists.push({
      kind: "allow",
      name: ALLOW_LIST_NAME,
      values: allowDomains,
      hash,
      description: `${MANAGED_MARKER} kind=allow count=${allowDomains.length} sha256=${hash}`,
    });
  }
  return lists;
}

function planLists(desiredLists, existingLists) {
  const byName = mapUniqueByName(existingLists, "list");
  return desiredLists.map((desired) => {
    const existing = byName.get(desired.name);
    requireOwned(existing, "list");
    if (existing && existing.type !== "DOMAIN") {
      throw new Error(`Managed list has unexpected type ${existing.type}: ${existing.name}`);
    }

    const unchanged =
      existing &&
      existing.count === desired.values.length &&
      descriptionHash(existing.description) === desired.hash;
    return {
      ...desired,
      existing,
      action: unchanged ? "unchanged" : existing ? "update" : "create",
    };
  });
}

function validateExistingLayout(existingLists, bucketCount) {
  const ownedBuckets = existingLists.filter(
    (list) =>
      list.description?.includes(`${MANAGED_MARKER} kind=bucket`) &&
      /^hagezi-light-\d{2}$/.test(list.name),
  );
  for (const list of ownedBuckets) {
    const previousTotal = descriptionBucketTotal(list.description);
    if (previousTotal !== undefined && previousTotal !== bucketCount) {
      throw new Error(
        `Existing layout uses ${previousTotal} buckets but configuration requests ${bucketCount}. ` +
          "Bucket-count migration is intentionally not automatic.",
      );
    }
  }
  return ownedBuckets;
}

function validateChangeWindow(newCount, ownedBuckets, allowLargeChange) {
  if (allowLargeChange || ownedBuckets.length === 0) return;
  const previousCount = ownedBuckets.reduce((sum, list) => sum + (list.count ?? 0), 0);
  if (previousCount < 10_000) return;

  const ratio = newCount / previousCount;
  if (ratio < 0.75 || ratio > 1.35) {
    throw new Error(
      `Compressed source changed too much: previous=${previousCount}, new=${newCount}, ratio=${ratio.toFixed(3)}. ` +
        "Review the upstream change and rerun with --allow-large-change if intentional.",
    );
  }
}

async function applyLists(client, listPlan, apply) {
  const resolved = [];
  for (const item of listPlan) {
    if (!apply) {
      resolved.push({ ...item, id: item.existing?.id });
      continue;
    }

    let resource = item.existing;
    if (item.action === "create") {
      resource = await client.createGatewayList({
        name: item.name,
        type: "DOMAIN",
        description: item.description,
        items: item.values.map((value) => ({ value })),
      });
      console.log(`  created ${item.name} (${item.values.length})`);
    } else if (item.action === "update") {
      resource = await client.updateGatewayList(item.existing.id, {
        name: item.name,
        description: item.description,
        items: item.values.map((value) => ({ value })),
      });
      console.log(`  updated ${item.name} (${item.values.length})`);
    }

    if (!resource?.id) throw new Error(`Cloudflare did not return an ID for ${item.name}`);
    resolved.push({ ...item, id: resource.id });
  }
  return resolved;
}

function makePolicyDescription(kind, signature) {
  return `${MANAGED_MARKER} kind=${kind} sha256=${signature}`;
}

function policyNeedsUpdate(existing, desired, signature) {
  return !(
    existing.description?.includes(`${MANAGED_MARKER} kind=${desired.kind}`) &&
    descriptionHash(existing.description) === signature &&
    existing.action === desired.body.action &&
    existing.enabled === desired.body.enabled &&
    existing.precedence === desired.body.precedence &&
    existing.filters?.length === 1 &&
    existing.filters[0] === "dns"
  );
}

async function upsertPolicy(client, rulesByName, desired, apply) {
  const existing = rulesByName.get(desired.name);
  requireOwned(existing, "policy");
  const signature = sha256Lines([
    desired.body.action,
    String(desired.body.enabled),
    String(desired.body.precedence),
    desired.body.traffic,
  ]);
  const body = {
    ...desired.body,
    name: desired.name,
    description: makePolicyDescription(desired.kind, signature),
  };
  const action = !existing
    ? "create"
    : policyNeedsUpdate(existing, desired, signature)
      ? "update"
      : "unchanged";

  if (apply && action === "create") {
    await client.createGatewayRule(body);
    console.log(`  created policy: ${desired.name}`);
  } else if (apply && action === "update") {
    await client.updateGatewayRule(existing.id, body);
    console.log(`  updated policy: ${desired.name}`);
  }
  return action;
}

function summarizePlan(plan) {
  return plan.reduce(
    (summary, item) => {
      summary[item.action] += 1;
      return summary;
    },
    { create: 0, update: 0, unchanged: 0 },
  );
}

export async function run(options) {
  console.log(`Mode: ${options.apply ? "APPLY" : "DRY RUN"}`);
  console.log(`Cloudflare account label: ${options.accountLabel}`);
  console.log(`Source: ${options.sourceUrl}`);

  const sourceText = await fetchTextWithRetry(options.sourceUrl);
  const source = parseDomainList(sourceText, { requireHageziLightHeader: true });
  if (
    source.domains.length < options.minSourceEntries ||
    source.domains.length > options.maxSourceEntries
  ) {
    throw new Error(
      `Source entry count ${source.domains.length} is outside the safety range ` +
        `${options.minSourceEntries}-${options.maxSourceEntries}`,
    );
  }

  const compressed = compressCoveredDomains(source.domains);
  const buckets = bucketDomains(compressed, options.bucketCount);
  const largestBucket = Math.max(...buckets.map((bucket) => bucket.length));
  if (buckets.some((bucket) => bucket.length === 0)) {
    throw new Error("At least one hash bucket is empty; reduce HAGEZI_BUCKET_COUNT");
  }
  if (largestBucket > options.maxEntriesPerList) {
    throw new Error(
      `Largest bucket has ${largestBucket} entries, exceeding Cloudflare's ` +
        `${options.maxEntriesPerList}-entry Standard limit`,
    );
  }

  const allowText = await readFile(options.allowlistFile, "utf8");
  const allowParsed = parseDomainList(allowText);
  const allowDomains = compressCoveredDomains(allowParsed.domains);
  if (allowDomains.length > options.maxEntriesPerList) {
    throw new Error(`Allowlist has ${allowDomains.length} entries; maximum is 1,000`);
  }

  const sourceVersion = source.metadata.version ?? "unknown";
  console.log(
    `HaGeZi: version=${sourceVersion}, raw=${source.domains.length}, compressed=${compressed.length}`,
  );
  console.log(
    `Buckets: count=${buckets.length}, min=${Math.min(...buckets.map((b) => b.length))}, ` +
      `max=${largestBucket}, allow=${allowDomains.length}`,
  );

  const hasAnyCredential = Boolean(options.accountId || options.apiToken);
  const hasBothCredentials = Boolean(options.accountId && options.apiToken);
  if (hasAnyCredential && !hasBothCredentials) {
    throw new Error(
      "Set both CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN, or neither for source-only dry-run",
    );
  }
  if (options.apply && !hasBothCredentials) {
    throw new Error("--apply requires CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN");
  }
  if (!hasBothCredentials) {
    console.log("Cloudflare: credentials not set; source-only dry run completed.");
    return;
  }

  const client = new CloudflareClient({
    accountId: options.accountId,
    apiToken: options.apiToken,
  });
  const verifiedToken = await client.verifyApiToken();
  console.log(`Cloudflare token: active (${verifiedToken.kind})`);
  await client.verifyGatewayAccess();
  console.log("Cloudflare Gateway access: OK");
  const existingLists = await client.listGatewayLists();
  const ownedBuckets = validateExistingLayout(existingLists, options.bucketCount);
  validateChangeWindow(compressed.length, ownedBuckets, options.allowLargeChange);

  const desiredLists = buildDesiredLists(buckets, allowDomains, sourceVersion);
  const listPlan = planLists(desiredLists, existingLists);
  const planSummary = summarizePlan(listPlan);
  const missingCount = planSummary.create;
  if (existingLists.length + missingCount > ACCOUNT_LIST_LIMIT) {
    throw new Error(
      `Cloudflare list quota would be exceeded: existing=${existingLists.length}, ` +
        `new=${missingCount}, limit=${ACCOUNT_LIST_LIMIT}`,
    );
  }

  console.log(
    `List plan: create=${planSummary.create}, update=${planSummary.update}, ` +
      `unchanged=${planSummary.unchanged}; account usage after=${existingLists.length + missingCount}/${ACCOUNT_LIST_LIMIT}`,
  );
  const resolvedLists = await applyLists(client, listPlan, options.apply);

  const bucketLists = resolvedLists.filter((list) => list.kind === "bucket");
  if (bucketLists.some((list) => !list.id)) {
    console.log("Policy plan: pending until new lists receive Cloudflare UUIDs.");
    return;
  }

  const rules = await client.listGatewayRules();
  const rulesByName = mapUniqueByName(rules, "policy");
  const blockTraffic = bucketLists
    .map((list) => `any(dns.domains[*] in $${list.id})`)
    .join(" or ");
  const blockAction = await upsertPolicy(
    client,
    rulesByName,
    {
      kind: "block",
      name: BLOCK_POLICY_NAME,
      body: {
        action: "block",
        enabled: true,
        precedence: 20,
        filters: ["dns"],
        identity: "",
        traffic: blockTraffic,
        rule_settings: { block_page_enabled: false },
      },
    },
    options.apply,
  );

  let allowAction = "not configured (allowlist empty)";
  const allowList = resolvedLists.find((list) => list.kind === "allow");
  if (allowList?.id) {
    allowAction = await upsertPolicy(
      client,
      rulesByName,
      {
        kind: "allow",
        name: ALLOW_POLICY_NAME,
        body: {
          action: "allow",
          enabled: true,
          precedence: 10,
          filters: ["dns"],
          identity: "",
          traffic: `any(dns.domains[*] in $${allowList.id})`,
        },
      },
      options.apply,
    );
  } else {
    const existingAllowPolicy = rulesByName.get(ALLOW_POLICY_NAME);
    requireOwned(existingAllowPolicy, "policy");
    if (existingAllowPolicy?.enabled) {
      allowAction = options.apply ? "disabled" : "disable";
      if (options.apply) {
        await client.updateGatewayRule(existingAllowPolicy.id, {
          action: "allow",
          name: ALLOW_POLICY_NAME,
          description: `${MANAGED_MARKER} kind=allow disabled=empty`,
          enabled: false,
          precedence: 10,
          filters: ["dns"],
          identity: "",
          traffic: existingAllowPolicy.traffic,
        });
        console.log(`  disabled policy: ${ALLOW_POLICY_NAME}`);
      }
    }
  }

  console.log(`Policy plan/result: block=${blockAction}, allow=${allowAction}`);
  console.log(options.apply ? "Sync applied successfully." : "Dry run completed; no changes were made.");
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) printHelp();
  else {
    run(options).catch((error) => {
      console.error(`ERROR: ${error.message}`);
      process.exitCode = 1;
    });
  }
}
