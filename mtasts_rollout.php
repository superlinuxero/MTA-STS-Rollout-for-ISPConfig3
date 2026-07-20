<?php
/**
 * mtasts_rollout.php
 * Version 0.1
 *
 * Rolls out MTA-STS for client domains hosted on ISPConfig, using the
 * ISPConfig Remote API (SOAP). For each domain, it:
 *   1. Verifies the main site has SSL + Let's Encrypt enabled.
 *   2. Creates the required DNS records (CNAME + 2 TXT) and bumps the
 *      zone's SOA serial so secondary nameservers pick them up.
 *   3. Creates the "mta-sts.<domain>" alias site, which gets its own
 *      Let's Encrypt certificate covering that hostname.
 *   4. If needed, re-triggers certificate reissuance so the alias is
 *      actually included as a SAN.
 *   5. Publishes the MTA-STS policy file to the site's docroot.
 * 
 * Tested against ISPConfig 3.3.1p1
 * 
 * Domains can be a fixed manual list, or auto-discovered from all DNS
 * zones with an MX record and a main site that has SSL + Let's Encrypt
 * enabled. See $DOMAIN_SOURCE below. Domains passed as command-line
 * arguments override both modes entirely, e.g.:
 *   php mtasts_rollout.php domain1.com domain2.com
 *
 * Runs with $DRY_RUN=1 by default: prints what it would do without
 * calling any write function. Set to 0 to actually apply changes.
 *
 * ====================================================================
 * REQUIRED REMOTE API PERMISSIONS
 * The ISPConfig remote user this script authenticates as needs exactly
 * these permission groups (System > Remote Users):
 *   - DNS zone functions      (dns_zone_get, dns_zone_update)
 *   - DNS cname functions     (dns_cname_get, dns_cname_add, dns_cname_update)
 *   - DNS txt functions       (dns_txt_get, dns_txt_add, dns_txt_update)
 *   - Sites Domain functions  (sites_web_domain_get)
 *   - Sites Aliasdomain functions (sites_web_aliasdomain_add, sites_web_aliasdomain_update)
 *   - Client functions        (client_get_id - resolves a site's owning
 *                               client_id from its sys_userid; this group
 *                               also exposes client_add/update/delete,
 *                               which this script never calls)
 * ====================================================================
 *
 * ====================================================================
 * HOW THE PIECES FIT TOGETHER
 *
 * DNS propagation: inserting a DNS record via the Remote API does not
 * by itself bump the zone's SOA serial, so secondary nameservers never
 * notice the change and keep serving the old zone. This script bumps
 * the serial itself (dns_zone_update, 'serial' field only) whenever a
 * DNS record was actually added or changed.
 *
 * Certificate reissuance: ISPConfig regenerates a site's Let's Encrypt
 * certificate (including any alias domains as SANs) when it processes
 * an insert or update event on that site's row. A plain no-op update
 * (writing the same value a field already has) does not generate an
 * event and is therefore not enough to trigger this - a genuine value
 * change is needed. This script uses a real active='n' -> active='y'
 * toggle on the alias's own row for that purpose.
 *
 * Because both the DNS insert and the alias insert happen within the
 * same run, the certificate request can occasionally run before DNS
 * has fully propagated, causing that attempt to fail validation. To
 * handle this without wasting time on domains that don't need it, the
 * script reads the site's actual certificate file from disk
 * (cert_already_has_san()) to check whether the alias is already
 * covered, and only waits + retriggers when it isn't. A domain that's
 * already fully set up is a fast no-op on any subsequent run.
 *
 * Ownership resolution: a site's 'sys_userid' field is not the same as
 * its 'client_id' - they are separate ID spaces. client_get_id() is
 * used to resolve the real client_id for both the website and its DNS
 * zone independently, since the two can belong to different clients.
 *
 * TXT record content: the _mta-sts TXT record's 'id' value should only
 * change when the policy file's actual content changes (per RFC 8461),
 * not on every run. This script decides that first by diffing the
 * policy file, then reuses the currently-deployed id when nothing
 * changed, or mints a fresh one when it did.
 * ====================================================================
 */

// ---------------------------------------------------------------------
// STARTUP CHECK: this script expects to run as root
// ---------------------------------------------------------------------
// Needed for chown/chgrp/mkdir/file writes under each client's own
// vhost directory (step 7e). Fails loudly here instead of producing
// confusing partial failures later in the per-domain loop.
if (function_exists('posix_getuid')) {
    if (posix_getuid() !== 0) {
        fwrite(STDERR, "ERROR: this script must be run as root (needed for chown/chgrp on each\n");
        fwrite(STDERR, "client's own vhost files). Current uid: " . posix_getuid() . "\n");
        exit(1);
    }
} else {
    $whoami = trim((string) @shell_exec('id -u'));
    if ($whoami !== '' && $whoami !== '0') {
        fwrite(STDERR, "ERROR: this script must be run as root (needed for chown/chgrp on each\n");
        fwrite(STDERR, "client's own vhost files). Current uid: {$whoami}\n");
        exit(1);
    } elseif ($whoami === '') {
        fwrite(STDERR, "WARNING: could not determine the current user (posix extension not\n");
        fwrite(STDERR, "available, and 'id -u' produced no output). This script expects to run\n");
        fwrite(STDERR, "as root - proceeding, but chown/chgrp/mkdir/file writes may fail\n");
        fwrite(STDERR, "silently or partially if it isn't.\n");
    }
}

// ---------------------------------------------------------------------
// CONFIGURATION
// ---------------------------------------------------------------------

$DRY_RUN = 1; // 1 = simulate only, 0 = actually apply changes

$ISPC_HOST = 'your-ispc-panel-url';
$ISPC_PORT = 8080;
$ISPC_USER = 'mtasts_automation';
$ISPC_PASS = 'CHANGE_THIS_PASSWORD';

$TLS_RPT_MAILBOX   = 'tls-reports@yourdomain.com';
$STS_MODE          = 'testing'; // switch to "enforce" after the observation period
$STS_MAX_AGE       = 604800;    // 7 days
$STS_POLICY_ID     = date('YmdHis'); // used only when the policy content actually changes

// How long to wait (seconds), when a retrigger is actually needed,
// between creating/detecting the alias and sending the LE-trigger
// toggle. Covers one server.php cron cycle (up to 60s) plus AXFR
// propagation to secondaries plus a safety margin. Only applies when
// the live certificate does not already have the alias as a SAN
// (cert_already_has_san()), so an already-working domain is never
// delayed, however many times the script is re-run. For a bulk run
// across many domains, this is a real per-affected-domain time cost.
$LE_TRIGGER_WAIT_SECONDS = 300;

// Text placed in a README-mta-sts.txt file alongside the policy file,
// to inform the customer that the file was created automatically.
$README_TEXT = "mta-sts.txt automatically created by Oenus to provide MTA-STS capabilities to your mail service. DO NOT DELETE IT. If in doubt, contact Oenus";

// Domain source: 'discover' automatically finds qualifying domains (see
// discover_domains() below - MX record present AND a main site with
// ssl='y'+ssl_letsencrypt='y'). 'manual' uses the fixed list in
// $MANUAL_DOMAINS below - useful for targeted testing.
$DOMAIN_SOURCE = 'manual'; // 'discover' or 'manual'

$MANUAL_DOMAINS = [
    'example-client.com',
    // 'other-client.com',
];

// Domains to never process when $DOMAIN_SOURCE = 'discover', even if
// they'd otherwise qualify. Has no effect in 'manual' mode.
$DISCOVERY_BLACKLIST = [
    // 'some-domain-to-never-touch.com',
];

// ---------------------------------------------------------------------
// REMOTE API CONNECTION
// ---------------------------------------------------------------------

function log_line($msg) {
    echo '[' . date('H:i:s') . "] $msg\n";
}

function dry($DRY_RUN, $desc) {
    log_line(($DRY_RUN ? '[DRY-RUN] ' : '[APPLYING] ') . $desc);
}

// Reads a site's own Let's Encrypt certificate directly from disk and
// checks whether $alias_fqdn is already present in its SAN list. This
// is the only reliable way to know whether a certificate reissue is
// actually needed - the ISPConfig API itself has no call that reflects
// the live, signed certificate content. Returns false (meaning "assume
// a retrigger is needed") on any read/parse failure.
function cert_already_has_san($site_home, $domain, $alias_fqdn) {
    $crt_file = rtrim($site_home, '/') . '/ssl/' . $domain . '-le.crt';

    if (!file_exists($crt_file)) {
        return false;
    }

    $cert_data = @file_get_contents($crt_file);
    if ($cert_data === false || $cert_data === '') {
        return false;
    }

    // openssl_x509_parse() on a full-chain PEM parses only the first
    // certificate in the file, which is the site's own leaf cert.
    $parsed = @openssl_x509_parse($cert_data);
    if ($parsed === false || !isset($parsed['extensions']['subjectAltName'])) {
        return false;
    }

    $san_raw = $parsed['extensions']['subjectAltName']; // "DNS:a.com, DNS:b.com, ..."
    $san_domains = [];
    foreach (explode(',', $san_raw) as $entry) {
        $entry = trim($entry);
        if (stripos($entry, 'DNS:') === 0) {
            $san_domains[] = substr($entry, 4);
        }
    }

    return in_array($alias_fqdn, $san_domains, true);
}

try {
    $client = new SoapClient(null, [
        'location' => "https://{$ISPC_HOST}:{$ISPC_PORT}/remote/index.php",
        'uri'      => "https://{$ISPC_HOST}:{$ISPC_PORT}/remote/",
        'trace'    => 1,
        'exceptions' => true,
        // Only needed if the panel's certificate is self-signed or the
        // hostname doesn't match exactly; remove otherwise.
        'stream_context' => stream_context_create([
            'ssl' => [
                'verify_peer'      => true,
                'verify_peer_name' => true,
            ],
        ]),
    ]);

    $session_id = $client->login($ISPC_USER, $ISPC_PASS);
    log_line("Login OK. session_id obtained.");
} catch (SoapFault $e) {
    log_line("Login ERROR: " . $e->getMessage());
    exit(1);
}

// ---------------------------------------------------------------------
// DOMAIN DISCOVERY (read-only)
// ---------------------------------------------------------------------
// A domain qualifies when:
//   1. Its DNS zone has at least one MX record (checked by parsing
//      dns_zone_get's 'rendered_zone' text, avoiding the need for the
//      separate 'DNS mx functions' permission group).
//   2. A main site (type='vhost') exists for that exact domain name,
//      with ssl='y' AND ssl_letsencrypt='y'.
function discover_domains($client, $session_id, $blacklist = []) {
    $qualifying = [];

    try {
        $zones = $client->dns_zone_get($session_id, []);
    } catch (SoapFault $e) {
        log_line("DISCOVERY ERROR: dns_zone_get failed: " . $e->getMessage());
        return $qualifying;
    }

    if (empty($zones)) {
        log_line("DISCOVERY: no DNS zones returned at all. Check permissions/connectivity.");
        return $qualifying;
    }

    log_line("DISCOVERY: " . count($zones) . " DNS zone(s) found, checking each...");

    foreach ($zones as $zone) {
        $origin = $zone['origin'] ?? '';
        $domain = rtrim($origin, '.');
        if ($domain === '') {
            continue;
        }

        if (in_array($domain, $blacklist, true)) {
            log_line("DISCOVERY: {$domain} - blacklisted, skipping.");
            continue;
        }

        $rendered = $zone['rendered_zone'] ?? '';
        $has_mx = (bool) preg_match('/\bMX\b/', $rendered);

        if (!$has_mx) {
            log_line("DISCOVERY: {$domain} - no MX record found, skipping.");
            continue;
        }

        try {
            $sites = $client->sites_web_domain_get($session_id, ['domain' => $domain]);
        } catch (SoapFault $e) {
            log_line("DISCOVERY: {$domain} - ERROR checking main site: " . $e->getMessage() . ", skipping.");
            continue;
        }

        if (empty($sites)) {
            log_line("DISCOVERY: {$domain} - has MX but no main website found, skipping.");
            continue;
        }

        $site = $sites[0];
        $site_type = $site['type'] ?? '';
        $ssl_enabled = ($site['ssl'] ?? 'n') === 'y';
        $le_enabled  = ($site['ssl_letsencrypt'] ?? 'n') === 'y';

        if ($site_type !== 'vhost') {
            log_line("DISCOVERY: {$domain} - matching site found but type='{$site_type}' (not 'vhost'), skipping.");
            continue;
        }

        if (!$ssl_enabled || !$le_enabled) {
            log_line("DISCOVERY: {$domain} - has MX and a main site, but ssl={$site['ssl']}/ssl_letsencrypt={$site['ssl_letsencrypt']} (needs both 'y'), skipping.");
            continue;
        }

        log_line("DISCOVERY: {$domain} - QUALIFIES (MX present, main site has ssl+LE enabled).");
        $qualifying[] = $domain;
    }

    return $qualifying;
}

// Command-line override: domains passed as arguments (e.g.
// `php mtasts_rollout.php domain1.com domain2.com`) take precedence
// over both $DOMAIN_SOURCE modes - $MANUAL_DOMAINS, $DISCOVERY_BLACKLIST,
// and discovery itself are all ignored when this is used.
$cli_domains = array_slice($argv, 1);

if (!empty($cli_domains)) {
    $DOMAINS = $cli_domains;
    log_line("Using domain(s) from the command line (" . count($DOMAINS) . "): " . implode(', ', $DOMAINS));
} elseif ($DOMAIN_SOURCE === 'discover') {
    log_line("=== Running domain discovery ===");
    $DOMAINS = discover_domains($client, $session_id, $DISCOVERY_BLACKLIST);
    log_line("=== Discovery finished: " . count($DOMAINS) . " domain(s) qualify ===");
    if (empty($DOMAINS)) {
        log_line("No domains qualified. Nothing to do.");
        $client->logout($session_id);
        exit(0);
    }
} else {
    $DOMAINS = $MANUAL_DOMAINS;
    log_line("Using manual domain list (" . count($DOMAINS) . " domain(s)). Set \$DOMAIN_SOURCE='discover' to auto-discover instead.");
}

// ---------------------------------------------------------------------
// PROCESS EACH DOMAIN
// ---------------------------------------------------------------------

$sts_txt_value  = "v=STSv1; id={$STS_POLICY_ID};";
$tlsrpt_txt_value = "v=TLSRPTv1; rua=mailto:{$TLS_RPT_MAILBOX}";
$dns_stamp = date('Y-m-d H:i:s'); // dns_rr.stamp has no usable default; must be passed explicitly

foreach ($DOMAINS as $domain) {
    log_line("=== Processing domain: $domain ===");

    // --- 1. Locate the main website ---
    try {
        $sites = $client->sites_web_domain_get($session_id, ['domain' => $domain]);
    } catch (SoapFault $e) {
        log_line("  ERROR looking up website for $domain: " . $e->getMessage());
        continue;
    }

    if (empty($sites)) {
        log_line("  WARNING: no main website found for $domain. Skipping (check manually).");
        continue;
    }

    $site = $sites[0];
    $parent_domain_id = $site['domain_id'];
    $sys_userid       = $site['sys_userid'] ?? null;

    // 'document_root' is the site's home directory (e.g.
    // /var/www/clients/client1/web39), not the public folder Apache
    // serves (which is {document_root}/web). The ssl/ folder lives
    // directly under the home directory, so both paths are kept.
    $site_home        = rtrim($site['document_root'] ?? '', '/');
    $docroot          = $site_home . '/web';

    if ($sys_userid === null) {
        log_line("  ERROR: could not determine sys_userid for $domain. Skipping domain.");
        continue;
    }

    try {
        $client_id = $client->client_get_id($session_id, $sys_userid);
    } catch (SoapFault $e) {
        log_line("  ERROR resolving client_id via client_get_id(sys_userid={$sys_userid}): " . $e->getMessage());
        continue;
    }

    log_line("  Site found. domain_id={$parent_domain_id}, docroot={$docroot}, sys_userid={$sys_userid}, resolved client_id={$client_id}");

    // Decide the policy file content now (read-only): the _mta-sts TXT
    // record built in step 5 needs to know whether the file content is
    // actually changing, to decide whether to mint a new id.
    $policy_content = "version: STSv1\n"
                    . "mode: {$STS_MODE}\n"
                    . "mx: m0.oenus.net\n"
                    . "mx: m1.oenus.net\n"
                    . "max_age: {$STS_MAX_AGE}\n";
    $policy_file_path = $docroot . '/.well-known/mta-sts.txt';
    $policy_needs_write = !file_exists($policy_file_path) || file_get_contents($policy_file_path) !== $policy_content;

    // --- 2. Prepare the alias domain parameters ---
    // sites_web_aliasdomain_add() is created later (step 7c), after DNS
    // is in place - see the note there for why.
    $alias_fqdn = "mta-sts.{$domain}";
    $alias_params = [
        'server_id'                => $site['server_id'],
        'parent_domain_id'         => $parent_domain_id,
        'domain'                   => $alias_fqdn,
        'type'                     => 'alias',
        'redirect_type'            => '',
        'redirect_path'            => '',
        'ssl_letsencrypt_exclude'  => 'n',
        'active'                   => 'y',
        // 'subdomain' is ENUM('none','www','*') and has no usable
        // default via the API; 'none' avoids ISPConfig also generating
        // a "www.mta-sts.<domain>" ServerAlias, for which no DNS record
        // is created.
        'subdomain'                => 'none',
    ];

    // --- 3. Locate the domain's DNS zone ---
    try {
        $zones = $client->dns_zone_get($session_id, ['origin' => "{$domain}."]);
    } catch (SoapFault $e) {
        log_line("  ERROR looking up DNS zone for $domain: " . $e->getMessage());
        continue;
    }

    if (empty($zones)) {
        log_line("  WARNING: no DNS zone found for $domain. Skipping DNS records.");
        continue;
    }

    $zone = $zones[0];
    $zone_id = $zone['id'] ?? $zone['domain_id'] ?? null;
    $zone_sys_userid = $zone['sys_userid'] ?? null;
    $current_serial = $zone['serial'] ?? null;

    if ($zone_id === null) {
        log_line("  ERROR: could not determine zone_id for $domain. Skipping DNS records.");
        continue;
    }

    if ($zone_sys_userid === null) {
        log_line("  ERROR: could not determine the zone's sys_userid for $domain. Skipping DNS records.");
        continue;
    }

    // A DNS zone can belong to a different client than the website
    // itself, so its client_id is resolved independently rather than
    // reusing $client_id from step 1.
    try {
        $zone_client_id = $client->client_get_id($session_id, $zone_sys_userid);
    } catch (SoapFault $e) {
        log_line("  ERROR resolving zone client_id via client_get_id(sys_userid={$zone_sys_userid}): " . $e->getMessage());
        continue;
    }

    log_line("  Zone found. zone_id={$zone_id}, zone_sys_userid={$zone_sys_userid}, resolved zone_client_id={$zone_client_id}, current_serial={$current_serial}");

    // Tracks whether any DNS write below actually happened, to decide
    // whether a serial bump is needed at all (step 7b).
    $dns_changed = false;

    // --- 4. CNAME mta-sts.<domain> -> <domain>. ---
    // Points at the domain's own root: it already resolves to the
    // correct server, and this way the alias naturally follows wherever
    // the domain itself is pointed in the future.
    $cname_target = "{$domain}.";
    $cname_params = [
        'server_id' => $zone['server_id'],
        'zone'      => $zone_id,
        'name'      => "mta-sts.{$domain}.",
        'type'      => 'CNAME',
        'data'      => $cname_target,
        'aux'       => 0,
        'ttl'       => 3600,
        'active'    => 'Y',
        'stamp'     => $dns_stamp,
    ];
    dry($DRY_RUN, "dns_cname_add mta-sts.{$domain}. -> {$cname_target}");
    if (!$DRY_RUN) {
        try {
            $existing_cname = $client->dns_cname_get($session_id, ['zone' => $zone_id, 'name' => "mta-sts.{$domain}."]);
        } catch (SoapFault $e) {
            $existing_cname = [];
        }
        if (!empty($existing_cname)) {
            $existing_data = $existing_cname[0]['data'] ?? null;
            $existing_id   = $existing_cname[0]['id'] ?? null;
            if ($existing_data === $cname_target) {
                log_line("  CNAME already existed and already points to {$cname_target}, not recreating: mta-sts.{$domain}.");
            } elseif ($existing_id === null) {
                log_line("  WARNING: CNAME exists with a different target ({$existing_data}) but could not determine its row id to fix it. Check manually.");
            } else {
                try {
                    $client->dns_cname_update($session_id, $zone_client_id, $existing_id, ['data' => $cname_target]);
                    $dns_changed = true;
                    log_line("  CNAME target corrected: mta-sts.{$domain}. was pointing to {$existing_data}, now {$cname_target}");
                } catch (SoapFault $e) {
                    log_line("  ERROR updating CNAME target: " . $e->getMessage());
                }
            }
        } else {
            try {
                $client->dns_cname_add($session_id, $zone_client_id, $cname_params);
                $dns_changed = true;
            } catch (SoapFault $e) {
                log_line("  ERROR creating CNAME: " . $e->getMessage());
            }
        }
    }

    // --- 5. TXT _mta-sts.<domain> ---
    // The record's 'id' is only regenerated when the policy file
    // content actually changed ($policy_needs_write, computed in
    // step 1); otherwise the currently-deployed id is reused.
    dry($DRY_RUN, "dns_txt_add/update _mta-sts.{$domain}. (id reused unless policy content changed)");
    if (!$DRY_RUN) {
        try {
            $existing_txt = $client->dns_txt_get($session_id, ['zone' => $zone_id, 'name' => "_mta-sts.{$domain}."]);
        } catch (SoapFault $e) {
            $existing_txt = [];
        }

        $existing_txt_data = $existing_txt[0]['data'] ?? null;
        $existing_txt_id   = $existing_txt[0]['id'] ?? null;

        if ($existing_txt_data !== null && !$policy_needs_write) {
            $domain_sts_txt_value = $existing_txt_data;
        } else {
            $domain_sts_txt_value = $sts_txt_value;
        }

        $txt_sts_params = [
            'server_id' => $zone['server_id'],
            'zone'      => $zone_id,
            'name'      => "_mta-sts.{$domain}.",
            'type'      => 'TXT',
            'data'      => $domain_sts_txt_value,
            'aux'       => 0,
            'ttl'       => 3600,
            'active'    => 'Y',
            'stamp'     => $dns_stamp,
        ];

        if (empty($existing_txt)) {
            try {
                $client->dns_txt_add($session_id, $zone_client_id, $txt_sts_params);
                $dns_changed = true;
                log_line("  TXT _mta-sts created: {$domain_sts_txt_value}");
            } catch (SoapFault $e) {
                log_line("  ERROR creating TXT _mta-sts: " . $e->getMessage());
            }
        } elseif ($existing_txt_data === $domain_sts_txt_value) {
            log_line("  TXT _mta-sts already existed and content unchanged, not updating.");
        } elseif ($existing_txt_id === null) {
            log_line("  WARNING: TXT _mta-sts exists with different content but could not determine its row id to fix it. Check manually.");
        } else {
            try {
                $client->dns_txt_update($session_id, $zone_client_id, $existing_txt_id, ['data' => $domain_sts_txt_value]);
                $dns_changed = true;
                log_line("  TXT _mta-sts updated: was \"{$existing_txt_data}\", now \"{$domain_sts_txt_value}\"");
            } catch (SoapFault $e) {
                log_line("  ERROR updating TXT _mta-sts: " . $e->getMessage());
            }
        }
    }

    // --- 6. TXT _smtp._tls.<domain> ---
    // Static content (no volatile id component), so a straightforward
    // content comparison decides whether an update is needed.
    dry($DRY_RUN, "dns_txt_add/update _smtp._tls.{$domain}. = \"{$tlsrpt_txt_value}\"");
    if (!$DRY_RUN) {
        try {
            $existing_tlsrpt = $client->dns_txt_get($session_id, ['zone' => $zone_id, 'name' => "_smtp._tls.{$domain}."]);
        } catch (SoapFault $e) {
            $existing_tlsrpt = [];
        }

        $existing_tlsrpt_data = $existing_tlsrpt[0]['data'] ?? null;
        $existing_tlsrpt_id   = $existing_tlsrpt[0]['id'] ?? null;

        $txt_tlsrpt_params = [
            'server_id' => $zone['server_id'],
            'zone'      => $zone_id,
            'name'      => "_smtp._tls.{$domain}.",
            'type'      => 'TXT',
            'data'      => $tlsrpt_txt_value,
            'aux'       => 0,
            'ttl'       => 3600,
            'active'    => 'Y',
            'stamp'     => $dns_stamp,
        ];

        if (empty($existing_tlsrpt)) {
            try {
                $client->dns_txt_add($session_id, $zone_client_id, $txt_tlsrpt_params);
                $dns_changed = true;
                log_line("  TXT _smtp._tls created.");
            } catch (SoapFault $e) {
                log_line("  ERROR creating TXT _smtp._tls: " . $e->getMessage());
            }
        } elseif ($existing_tlsrpt_data === $tlsrpt_txt_value) {
            log_line("  TXT _smtp._tls already existed and content unchanged, not updating.");
        } elseif ($existing_tlsrpt_id === null) {
            log_line("  WARNING: TXT _smtp._tls exists with different content but could not determine its row id to fix it. Check manually.");
        } else {
            try {
                $client->dns_txt_update($session_id, $zone_client_id, $existing_tlsrpt_id, ['data' => $tlsrpt_txt_value]);
                $dns_changed = true;
                log_line("  TXT _smtp._tls updated: was \"{$existing_tlsrpt_data}\", now \"{$tlsrpt_txt_value}\"");
            } catch (SoapFault $e) {
                log_line("  ERROR updating TXT _smtp._tls: " . $e->getMessage());
            }
        }
    }

    // --- 7. Bump the zone's SOA serial ---
    // Inserting/updating a dns_rr record does not by itself increment
    // the zone serial, so secondary nameservers never notice the change
    // and keep serving the old zone. Only runs if something actually
    // changed above, to avoid an unnecessary AXFR on unchanged domains.
    if ($dns_changed && $current_serial !== null) {
        $new_serial = $current_serial + 1;
        dry($DRY_RUN, "dns_zone_update zone_id={$zone_id}: serial {$current_serial} -> {$new_serial}");
        if (!$DRY_RUN) {
            try {
                $client->dns_zone_update($session_id, $zone_client_id, $zone_id, ['serial' => $new_serial]);
                log_line("  Zone serial bumped: {$current_serial} -> {$new_serial}");
            } catch (SoapFault $e) {
                log_line("  ERROR bumping zone serial: " . $e->getMessage());
            }
        }
    } elseif ($dns_changed) {
        log_line("  WARNING: DNS records changed but current_serial could not be read - serial NOT bumped. Check manually.");
    }

    // --- Check the live certificate's SAN list (read-only) ---
    // Decides whether a certificate reissue is actually needed - see
    // cert_already_has_san() above.
    $cert_has_alias_san = cert_already_has_san($site_home, $domain, $alias_fqdn);
    if ($cert_has_alias_san) {
        log_line("  Certificate already includes {$alias_fqdn} as a SAN - no LE retrigger needed.");
    } else {
        log_line("  Certificate does NOT yet include {$alias_fqdn} as a SAN - LE retrigger will be needed.");
    }

    // A plain no-op update (writing the same value a field already has)
    // does not generate a processable event in ISPConfig, so a genuine
    // active 'n' -> 'y' toggle is used instead: two real updates, each
    // of which can trigger a certificate reissue.
    $needs_le_retrigger = !$cert_has_alias_san;
    dry($DRY_RUN, "sites_web_aliasdomain_update toggle active n->y on alias domain_id=" . '<pending>' . " to trigger/re-trigger LE for $domain"
        . ($needs_le_retrigger ? '' : ' (not needed - certificate already covers the alias)'));

    // --- 7c. Create the alias domain ---
    // Created after the DNS records + serial bump above: ISPConfig's
    // certificate reissue is triggered by this insert event, and needs
    // the CNAME to already resolve, or the attempt fails validation.
    dry($DRY_RUN, "sites_web_aliasdomain_add for $alias_fqdn with parent_domain_id=$parent_domain_id");
    $alias_domain_id = null;
    if (!$DRY_RUN) {
        try {
            $existing_alias = $client->sites_web_domain_get($session_id, ['domain' => $alias_fqdn]);
        } catch (SoapFault $e) {
            $existing_alias = [];
        }

        if (!empty($existing_alias)) {
            log_line("  Alias domain already existed, not recreating: $alias_fqdn");
            $alias_domain_id = $existing_alias[0]['domain_id'] ?? null;
        } else {
            try {
                $client->sites_web_aliasdomain_add($session_id, $client_id, $alias_params);
                log_line("  Alias domain created: $alias_fqdn");
                $created = $client->sites_web_domain_get($session_id, ['domain' => $alias_fqdn]);
                $alias_domain_id = $created[0]['domain_id'] ?? null;
            } catch (SoapFault $e) {
                log_line("  ERROR creating alias domain: " . $e->getMessage());
            }
        }

        // --- 7d. Re-trigger certificate reissue if needed ---
        if ($needs_le_retrigger && $alias_domain_id !== null) {
            log_line("  Waiting {$LE_TRIGGER_WAIT_SECONDS}s for the DNS cron cycle + AXFR to secondaries before re-triggering LE...");
            sleep($LE_TRIGGER_WAIT_SECONDS);

            try {
                $client->sites_web_aliasdomain_update($session_id, $client_id, $alias_domain_id, ['active' => 'n']);
                $client->sites_web_aliasdomain_update($session_id, $client_id, $alias_domain_id, ['active' => 'y']);
                log_line("  LE trigger toggle (active n->y) sent for alias domain_id={$alias_domain_id}");
            } catch (SoapFault $e) {
                log_line("  ERROR sending LE trigger toggle: " . $e->getMessage());
                log_line("  IMPORTANT: verify manually that the alias is active='y' in the panel - the toggle may have been interrupted mid-way.");
            }
        } elseif ($alias_domain_id === null) {
            log_line("  ERROR: could not determine alias_domain_id, skipping the LE trigger toggle. Check for earlier errors above.");
        }
    }

    // --- 7e. Publish the policy file to the site's docroot ---
    // Direct local filesystem write (not via the Remote API): only
    // touches {docroot}/.well-known/mta-sts.txt of the site, matching
    // its existing ownership/permissions.
    if ($docroot !== '' && is_dir($docroot)) {
        $well_known_dir = $docroot . '/.well-known';

        dry($DRY_RUN, "write {$policy_file_path}" . ($policy_needs_write ? '' : ' (no changes, would be skipped)'));

        if (!$DRY_RUN && $policy_needs_write) {
            $owner_uid = fileowner($docroot);
            $owner_gid = filegroup($docroot);

            $dir_ready = is_dir($well_known_dir);
            if (!$dir_ready) {
                $dir_ready = mkdir($well_known_dir, 0755, true);
                if ($dir_ready) {
                    @chown($well_known_dir, $owner_uid);
                    @chgrp($well_known_dir, $owner_gid);
                } else {
                    log_line("  ERROR: could not create {$well_known_dir} - skipping file write (would fail anyway).");
                }
            }

            if ($dir_ready) {
                if (file_put_contents($policy_file_path, $policy_content) === false) {
                    log_line("  ERROR: could not write {$policy_file_path}");
                } else {
                    @chown($policy_file_path, $owner_uid);
                    @chgrp($policy_file_path, $owner_gid);
                    @chmod($policy_file_path, 0644);
                    log_line("  Policy file written: {$policy_file_path}");

                    // Also write a README file so the customer knows this
                    // file was placed here automatically (and why).
                    $readme_path = $well_known_dir . '/README-mta-sts.txt';
                    if (!file_exists($readme_path) || file_get_contents($readme_path) !== $README_TEXT) {
                        if (file_put_contents($readme_path, $README_TEXT) !== false) {
                            @chown($readme_path, $owner_uid);
                            @chgrp($readme_path, $owner_gid);
                            @chmod($readme_path, 0644);
                            log_line("  README file written: {$readme_path}");
                        } else {
                            log_line("  ERROR: could not write {$readme_path}");
                        }
                    }
                }
            }
        }
    } elseif ($docroot !== '') {
        log_line("  WARNING: docroot '{$docroot}' does not exist on the local filesystem. Check manually.");
    }

    log_line("=== End $domain ===\n");
}

$client->logout($session_id);
log_line("Process finished. DRY_RUN=" . $DRY_RUN);
log_line("");
log_line("VERIFICATION (manual, ~2 minutes after this run):");
log_line("  1. dig @ns1/ns2/ns3 CNAME mta-sts.<domain> +short   (all 3 must resolve)");
log_line("  2. tail -60 /var/log/ispconfig/acme.log             (look for the new SAN)");
log_line("  3. curl -sSL https://mta-sts.<domain>/.well-known/mta-sts.txt");
