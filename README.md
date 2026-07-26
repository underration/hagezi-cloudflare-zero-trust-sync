# HaGeZi Light → Cloudflare Zero Trust Sync

Synchronize the [HaGeZi Light](https://github.com/hagezi/dns-blocklists) domain blocklist to Cloudflare Zero Trust Gateway. The tool manages Gateway DNS block policies and is designed for a small home or personal network.

## What it does

- Downloads the upstream `domains/light.txt` list over HTTPS and validates its header, count, and domain syntax.
- Removes domains already covered by a parent domain, since Cloudflare's **Domain** selector also matches subdomains.
- Splits the compacted list across 64 stable hash buckets, each kept within the 1,000-item Gateway List limit.
- Creates or updates `hagezi-light-00` through `hagezi-light-63` and one managed DNS block policy.
- Optionally maintains a higher-priority allow policy from `allowlist.txt`.
- Updates only buckets whose content has changed. It never deletes Cloudflare resources.

Stable buckets prevent an upstream insertion from rewriting every list. Normal runs are dry runs; Cloudflare is changed only with `--apply`.

## Safety checks

The tool stops before writing if the upstream list is malformed, its size is unexpectedly outside 50,000–200,000 entries, a bucket exceeds 1,000 entries, a matching resource lacks this tool's management marker, the compacted count changes too sharply, or the account would exceed its Gateway List allowance.

## Prerequisites

- Node.js 22 or later
- A Cloudflare account with Zero Trust enabled
- A scoped Cloudflare API token with **Account → Zero Trust → Edit** permission for that account

Cloudflare's [DNS filtering guide](https://developers.cloudflare.com/cloudflare-one/traffic-policies/get-started/dns/) and [Lists documentation](https://developers.cloudflare.com/cloudflare-one/reusable-components/lists/) explain the Gateway resources created by this tool.

## Setup

1. Find the Account ID in **Cloudflare Dashboard → Account Home**.
2. Create a scoped API token in **My Profile → API Tokens → Create Token → Create Custom Token**. Restrict it to the target account and grant **Account → Zero Trust → Edit**.
3. Copy the example environment file and fill in your own values:

```bash
cp .env.example .env
```

```dotenv
CLOUDFLARE_ACCOUNT_LABEL=My Cloudflare account
CLOUDFLARE_ACCOUNT_ID=your-account-id
CLOUDFLARE_API_TOKEN=your-scoped-api-token
```

Keep the token out of source code, screenshots, and `allowlist.txt`. `.env` is excluded from Git.

## Run it

Install dependencies, test, and review a dry run:

```bash
npm ci
npm test
npm run sync
```

Apply the synchronization only after reviewing the dry-run output:

```bash
npm run sync:apply
```

If you have independently verified a legitimate, unusually large upstream change, bypass the change-size guard once:

```bash
node --env-file=.env src/cli.mjs --apply --allow-large-change
```

## Allowlist

Add one domain per line to `allowlist.txt`; wildcards are not needed.

```text
example.com
service.example.net
```

The allow policy has precedence 10 and the HaGeZi block policy has precedence 20. If the allowlist is empty, no allow policy is created; a previously managed allow policy is disabled.

## Configure DNS resolution

The sync creates Lists and policies. To send your network's DNS queries through Gateway, also create a [DNS location](https://developers.cloudflare.com/cloudflare-one/networks/resolvers-and-proxies/dns/locations/) in the Zero Trust dashboard and configure an appropriate DNS endpoint on your router or devices. Keep source-IP filtering and dynamic public IP addresses in mind when using shared IPv4 resolvers.

DNS filtering cannot remove ad elements already included in a page, and it cannot reliably block ads hosted on the same domain as the content. Devices or applications that use their own encrypted DNS resolver can also bypass a router-level configuration.

## GitHub Actions

`.github/workflows/sync.yml` runs tests and performs a scheduled sync daily at 03:17 JST. Add these repository secrets under **Settings → Secrets and variables → Actions**:

- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_API_TOKEN`

`CLOUDFLARE_ACCOUNT_LABEL` is optional and can be set as a repository variable. For the first manual run, leave **Apply changes to Cloudflare** off and inspect the dry-run log. Run it again with the option enabled to apply. Scheduled runs apply changes automatically.

## Limits and notes

- An account with 36 or more pre-existing Gateway Lists might not have room for the 64 managed blocklists plus an allowlist.
- This tool intentionally does not migrate bucket counts or delete managed resources.
- The HaGeZi list is fetched at runtime and is not redistributed by this repository. Review the upstream project's GPL-3.0 license and disclaimer before use.

## License

This tool is released under the [MIT License](LICENSE).
