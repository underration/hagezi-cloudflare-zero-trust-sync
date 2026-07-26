import assert from "node:assert/strict";
import test from "node:test";
import {
  bucketDomains,
  compressCoveredDomains,
  normalizeDomain,
  parseDomainList,
  sha256Lines,
} from "../src/domains.mjs";

test("normalizes ASCII, Unicode, case, and a trailing dot", () => {
  assert.equal(normalizeDomain("Example.COM."), "example.com");
  assert.equal(normalizeDomain("例え.テスト"), "xn--r8jz45g.xn--zckzah");
  assert.equal(normalizeDomain("*.example.com"), null);
  assert.equal(normalizeDomain("localhost"), null);
});

test("parses and validates a HaGeZi Light header", () => {
  const text = `# Title: HaGeZi's Light DNS Blocklist
# Number of entries: 3
# Version: test.1
example.com
ads.example.net
tracker.example.org
`;
  const parsed = parseDomainList(text, { requireHageziLightHeader: true });
  assert.deepEqual(parsed.domains, ["ads.example.net", "example.com", "tracker.example.org"]);
  assert.equal(parsed.metadata.version, "test.1");
});

test("rejects a header count mismatch", () => {
  const text = `# Title: HaGeZi's Light DNS Blocklist
# Number of entries: 2
example.com
`;
  assert.throws(
    () => parseDomainList(text, { requireHageziLightHeader: true }),
    /Source count mismatch/,
  );
});

test("removes descendants when an ancestor is already blocked", () => {
  const compressed = compressCoveredDomains([
    "deep.ads.example.com",
    "ads.example.com",
    "example.com",
    "independent.example.net",
  ]);
  assert.deepEqual(compressed, ["example.com", "independent.example.net"]);
});

test("stable buckets preserve every domain exactly once", () => {
  const domains = ["a.example", "b.example", "c.example", "d.example"];
  const first = bucketDomains(domains, 3);
  const second = bucketDomains([...domains].reverse(), 3);
  assert.deepEqual(first, second);
  assert.deepEqual(first.flat().sort(), domains);
  assert.equal(sha256Lines(domains), sha256Lines([...domains]));
  assert.notEqual(sha256Lines(domains), sha256Lines([...domains].reverse()));
});
