# mtasts_rollout.php

Automates MTA-STS rollout for client domains hosted on **ISPConfig**, using the ISPConfig Remote API (SOAP).

For each domain, the script:

1. Verifies the site has SSL + Let's Encrypt enabled.
2. Creates DNS records (CNAME `mta-sts`, TXT `_mta-sts`, TXT `_smtp._tls`) and bumps the SOA serial so secondaries pick them up.
3. Creates a `mta-sts.<domain>` alias site under the main site.
4. If the live certificate doesn't already include the alias as a SAN, waits for propagation then triggers reissuance via an `active` toggle.
5. Publishes `mta-sts.txt` (and a `README-mta-sts.txt`) to the site's docroot.

## Requirements

- ISPConfig 3.3+ (may work with older versions) with SOAP Remote API enabled (tested under ISPC3.3.1p1)
- PHP 7+ with `soap`, `openssl`, and `posix` extensions
- Root access on the ISPConfig server (for local filesystem writes)
- A dedicated ISPConfig remote user with these permission groups:
  - DNS zone functions
  - DNS cname functions
  - DNS txt functions
  - Sites Domain functions
  - Sites Aliasdomain functions
  - Client functions

## Disclaimer

This script is provided as-is, no warranty, no responsability if it nukes your system.

## Quick Start


```bash
# Run with config set in the script
php mtasts_rollout.php

# Run for a single domain
php mtasts_rollout.php example.com
```

Edit the `$ISPC_*` config at the top of the script, then run with `$DRY_RUN = 1` (default) to preview changes. Once you've verified it works for your system, change `$DRY_RUN = 0` to apply changes when run.

## Domain Sources

Three ways to specify domains, evaluated in order:

| Method | How |
|--------|-----|
| **Manual list** | `$DOMAIN_SOURCE = 'manual'` (default) — uses the `$MANUAL_DOMAINS` array |
| **Auto-discovery** | `$DOMAIN_SOURCE = 'discover'` — scans all DNS zones for MX records + qualifying sites |
| **Command-line arguments** | `php mtasts_rollout.php domain1.com domain2.com` — overrides everything else |

## What It Does (Write Operations)

| # | Call | Purpose |
|---|------|---------|
| 1 | `sites_web_aliasdomain_add` | Creates `mta-sts.<domain>` alias site |
| 2 | `sites_web_aliasdomain_update` | `active` n→y toggle to trigger LE reissue (only when needed) |
| 3 | `dns_cname_add` / `dns_cname_update` | CNAME `mta-sts` → domain root |
| 4 | `dns_txt_add` / `dns_txt_update` | TXT `_mta-sts` policy record |
| 5 | `dns_txt_add` / `dns_txt_update` | TXT `_smtp._tls` TLS reporting record |
| 6 | `dns_zone_update` | SOA serial bump (only when DNS records changed) |
| 7 | `file_put_contents` (local) | Writes `mta-sts.txt` and `README-mta-sts.txt` to the site's docroot |

All Remote API calls respect ISPConfig's normal datalog/cron flow. No direct database or Apache manipulation.

## Verification

After a run, verify manually:

```bash
# DNS propagation (all 3 nameservers must resolve)
dig @ns1 CNAME mta-sts.<domain> +short
dig @ns2 CNAME mta-sts.<domain> +short
dig @ns3 CNAME mta-sts.<domain> +short

# Certificate renewal
tail -60 /var/log/ispconfig/acme.log

# Policy file reachability
curl -sSL https://mta-sts.<domain>/.well-known/mta-sts.txt
```

## Design Notes

- **No-op safety**: every write is idempotent — reads before writes, diffs content, skips unchanged.
- **DNS serial bump**: the Remote API does NOT auto-increment the SOA serial; the script does this explicitly. Confirmed working via `dig` against all three nameservers.
- **LE retrigger**: checks the live certificate on disk (`cert_already_has_san()`) rather than inferring from DB changes. A domain already fully set up is a fast no-op on re-runs.
- **Client ownership**: resolves `client_id` independently for the site and its DNS zone via `client_get_id()`, since they can belong to different clients.
- **DNSSEC compatible**: newly created records receive correct RRSIGs automatically.

## License

MIT
