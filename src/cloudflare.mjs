const DEFAULT_BASE_URL = "https://api.cloudflare.com/client/v4";

export class CloudflareApiError extends Error {
  constructor(message, { status, errors = [] } = {}) {
    super(message);
    this.name = "CloudflareApiError";
    this.status = status;
    this.errors = errors;
  }
}

function errorMessage(payload, status) {
  const details = (payload?.errors ?? [])
    .map((error) => `${error.code ?? "?"}: ${error.message ?? "Unknown error"}`)
    .join("; ");
  return `Cloudflare API request failed (${status})${details ? `: ${details}` : ""}`;
}

export class CloudflareClient {
  constructor({ accountId, apiToken, baseUrl = DEFAULT_BASE_URL, fetchImpl = fetch }) {
    if (!accountId) throw new Error("CLOUDFLARE_ACCOUNT_ID is required");
    if (!apiToken) throw new Error("CLOUDFLARE_API_TOKEN is required");
    this.accountId = accountId;
    this.apiToken = apiToken;
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.fetchImpl = fetchImpl;
  }

  async request(method, path, body, attempt = 0) {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.apiToken}`,
        "Content-Type": "application/json",
        "User-Agent": "hagezi-cf-zero-trust-sync/1.0",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(60_000),
    });

    if ((response.status === 429 || response.status >= 500) && attempt < 3) {
      const retryAfter = Number.parseInt(response.headers.get("retry-after") ?? "", 10);
      const delayMs = Number.isFinite(retryAfter)
        ? Math.min(retryAfter * 1_000, 30_000)
        : 500 * 2 ** attempt;
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      return this.request(method, path, body, attempt + 1);
    }

    let payload;
    try {
      payload = await response.json();
    } catch {
      throw new CloudflareApiError(`Cloudflare API returned non-JSON (${response.status})`, {
        status: response.status,
      });
    }

    if (!response.ok || payload.success !== true) {
      throw new CloudflareApiError(errorMessage(payload, response.status), {
        status: response.status,
        errors: payload.errors,
      });
    }

    return payload;
  }

  accountPath(suffix) {
    return `/accounts/${encodeURIComponent(this.accountId)}${suffix}`;
  }

  async verifyApiToken() {
    if (this.apiToken.startsWith("cfk_")) {
      throw new Error(
        "CLOUDFLARE_API_TOKEN contains a Global API Key. Create a scoped User or Account API Token instead.",
      );
    }

    const candidates = this.apiToken.startsWith("cfat_")
      ? [{ kind: "account", path: this.accountPath("/tokens/verify") }]
      : this.apiToken.startsWith("cfut_")
        ? [{ kind: "user", path: "/user/tokens/verify" }]
        : [
            { kind: "user", path: "/user/tokens/verify" },
            { kind: "account", path: this.accountPath("/tokens/verify") },
          ];

    for (const candidate of candidates) {
      try {
        const payload = await this.request("GET", candidate.path);
        if (payload.result?.status !== "active") {
          throw new Error(`Cloudflare API token status is ${payload.result?.status ?? "unknown"}`);
        }
        return { kind: candidate.kind, ...payload.result };
      } catch (error) {
        if (!(error instanceof CloudflareApiError) || ![401, 403].includes(error.status)) {
          throw error;
        }
      }
    }

    throw new Error(
      "Cloudflare rejected CLOUDFLARE_API_TOKEN as invalid. Copy the API token secret shown at creation " +
        "(including its cfut_ or cfat_ prefix); do not use a Token ID, Global API Key, Access service token, or Gateway DNS token.",
    );
  }

  async verifyGatewayAccess() {
    try {
      const payload = await this.request("GET", this.accountPath("/gateway"));
      return payload.result;
    } catch (error) {
      if (error instanceof CloudflareApiError && [401, 403].includes(error.status)) {
        throw new Error(
          "The API token is active but cannot access this account's Zero Trust Gateway. " +
            "Grant Account > Zero Trust > Edit (Zero Trust Write) and scope the token to the same " +
            "account as CLOUDFLARE_ACCOUNT_ID. A scoped User API Token (cfut_) is recommended.",
        );
      }
      throw error;
    }
  }

  async listAll(path) {
    const first = await this.request("GET", path);
    const results = [...(first.result ?? [])];
    const totalCount = first.result_info?.total_count ?? results.length;
    const perPage = first.result_info?.per_page ?? results.length;

    if (results.length >= totalCount || perPage === 0) return results;

    const seen = new Set(results.map((item) => item.id));
    const totalPages = Math.ceil(totalCount / perPage);
    for (let page = 2; page <= totalPages; page += 1) {
      const separator = path.includes("?") ? "&" : "?";
      const payload = await this.request(
        "GET",
        `${path}${separator}page=${page}&per_page=${perPage}`,
      );
      for (const item of payload.result ?? []) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          results.push(item);
        }
      }
    }

    if (results.length < totalCount) {
      throw new Error(
        `Cloudflare API pagination was incomplete: expected ${totalCount}, received ${results.length}`,
      );
    }
    return results;
  }

  async listGatewayLists() {
    return this.listAll(this.accountPath("/gateway/lists"));
  }

  async createGatewayList(body) {
    const payload = await this.request("POST", this.accountPath("/gateway/lists"), body);
    return payload.result;
  }

  async updateGatewayList(listId, body) {
    const payload = await this.request(
      "PUT",
      this.accountPath(`/gateway/lists/${encodeURIComponent(listId)}`),
      body,
    );
    return payload.result;
  }

  async listGatewayRules() {
    return this.listAll(this.accountPath("/gateway/rules"));
  }

  async createGatewayRule(body) {
    const payload = await this.request("POST", this.accountPath("/gateway/rules"), body);
    return payload.result;
  }

  async updateGatewayRule(ruleId, body) {
    const payload = await this.request(
      "PUT",
      this.accountPath(`/gateway/rules/${encodeURIComponent(ruleId)}`),
      body,
    );
    return payload.result;
  }
}
