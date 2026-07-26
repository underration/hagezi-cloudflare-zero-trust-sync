import { createHash } from "node:crypto";
import { domainToASCII } from "node:url";

const HEADER_PATTERN = /^#\s*([^:]+):\s*(.*)$/;

export function normalizeDomain(value) {
  const trimmed = value.trim().toLowerCase().replace(/\.$/, "");
  if (!trimmed || trimmed.includes("/") || trimmed.includes("*")) return null;

  const ascii = domainToASCII(trimmed);
  if (!ascii || ascii.length > 253) return null;

  const labels = ascii.split(".");
  if (labels.length < 2) return null;
  if (
    labels.some(
      (label) =>
        label.length === 0 ||
        label.length > 63 ||
        !/^[a-z0-9-]+$/.test(label) ||
        label.startsWith("-") ||
        label.endsWith("-"),
    )
  ) {
    return null;
  }

  return ascii;
}

export function parseDomainList(text, { requireHageziLightHeader = false } = {}) {
  const headers = new Map();
  const domains = new Set();
  const invalid = [];

  for (const [index, rawLine] of text.split(/\r?\n/).entries()) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith("#")) {
      const match = line.match(HEADER_PATTERN);
      if (match) headers.set(match[1].trim().toLowerCase(), match[2].trim());
      continue;
    }

    const domain = normalizeDomain(line);
    if (domain) domains.add(domain);
    else invalid.push({ line: index + 1, value: line });
  }

  if (invalid.length > 0) {
    const examples = invalid
      .slice(0, 5)
      .map(({ line, value }) => `line ${line}: ${value}`)
      .join(", ");
    throw new Error(`Source contains ${invalid.length} invalid domain entries (${examples})`);
  }

  if (requireHageziLightHeader) {
    const title = headers.get("title") ?? "";
    if (!/hagezi.*light.*dns blocklist/i.test(title)) {
      throw new Error(`Unexpected source title: ${title || "<missing>"}`);
    }

    const declaredCountText = headers.get("number of entries");
    const declaredCount = Number.parseInt(declaredCountText ?? "", 10);
    if (!Number.isInteger(declaredCount) || declaredCount !== domains.size) {
      throw new Error(
        `Source count mismatch: header=${declaredCountText ?? "<missing>"}, parsed=${domains.size}`,
      );
    }
  }

  return {
    domains: [...domains].sort(),
    metadata: Object.fromEntries(headers),
  };
}

export function compressCoveredDomains(domains) {
  const all = new Set(domains);
  const compressed = [];

  for (const domain of all) {
    const labels = domain.split(".");
    let covered = false;

    // dns.domains contains the queried domain and its registrable ancestors.
    // Never compare a single-label TLD.
    for (let index = 1; index < labels.length - 1; index += 1) {
      if (all.has(labels.slice(index).join("."))) {
        covered = true;
        break;
      }
    }

    if (!covered) compressed.push(domain);
  }

  return compressed.sort();
}

function stableBucketIndex(value, bucketCount) {
  const digest = createHash("sha256").update(value).digest();
  return digest.readUInt32BE(0) % bucketCount;
}

export function bucketDomains(domains, bucketCount) {
  if (!Number.isInteger(bucketCount) || bucketCount < 1) {
    throw new Error("bucketCount must be a positive integer");
  }

  const buckets = Array.from({ length: bucketCount }, () => []);
  for (const domain of domains) {
    buckets[stableBucketIndex(domain, bucketCount)].push(domain);
  }
  for (const bucket of buckets) bucket.sort();
  return buckets;
}

export function sha256Lines(values) {
  return createHash("sha256").update(values.join("\n")).digest("hex");
}
