# Installation and configuration

## 1. Deployment prerequisites

This guide targets an on-premises Splunk Enterprise Security search tier, either standalone or clustered. Example baseline: Splunk Enterprise 10.4.x, ES 8.x, AITK 6.2.0, compatible PSC 4.3.5, SSE and Local AI Assistant 1.0.2. These are examples, not a certification of the complete stack. Check each installed version and its current vendor support matrix, including OS, architecture, Python runtime and ES compatibility. AITK 6.2 documentation lists PSC 4.3.5/4.3.6; this guide uses 4.3.5 as an example, not a requirement for every release.

Obtain approved packages for AITK, Python for Scientific Computing (PSC), SSE, Local AI Assistant and any required CIM/technology add-ons. ES and CIM may already be installed; do not reinstall or overwrite bundled components blindly. Preserve custom models and algorithms before PSC upgrades. Follow vendor clean-install requirements for replacing old PSC versions.

## 2. Offline package preparation

On an approved connected staging system, download the compatible package versions from Splunkbase or the authorized source, capture trusted checksums and license information, scan the packages and transfer through the approved air-gap process. Include any locally reviewed OAI patch, internal CA chain and approved model artifacts if managing the inference server. Stage them under an approved directory such as `/srv/offline/splunk-ai`.

```bash
cd /srv/offline/splunk-ai
sha256sum -c SHA256SUMS
# Inspect each archive before extraction (example filename).
tar -tzf ai-toolkit.spl | head -30
```

The checksum manifest must come from a trusted staging process; hashing files after arrival alone does not establish authenticity. File names in this guide are placeholders. Inspect archive paths for traversal and unexpected content before unpacking. Ensure disk capacity, maintenance approval and rollback backups.

## 3. Install on a standalone search head

Install compatible PSC first, then AITK, SSE and optionally OAI. Use the Splunk service account and actual package names. For a new installation, examples are:

```bash
sudo -u splunk /opt/splunk/bin/splunk install app /srv/offline/splunk-ai/psc.spl
sudo -u splunk /opt/splunk/bin/splunk install app /srv/offline/splunk-ai/ai-toolkit.spl
sudo -u splunk /opt/splunk/bin/splunk install app /srv/offline/splunk-ai/security-essentials.spl
sudo -u splunk /opt/splunk/bin/splunk install app /srv/offline/splunk-ai/local-ai-assistant.spl
```

Restart as required by the package instructions and the site's service manager. Do not use standalone installation directly on SHC members for deployer-managed apps. Upgrade existing apps using their supported upgrade process rather than the new-install commands above.

## 4. Install on a search head cluster

Back up the Deployer app tree and relevant member-local configuration, knowledge objects, credentials and models using supported backup procedures. Keep rollback archives outside the deployable app tree. Check cluster health from a member:

```bash
/opt/splunk/bin/splunk show shcluster-status
```

Extract reviewed packages into a staging directory, verify actual app directory names, then copy the app trees to `$SPLUNK_HOME/etc/shcluster/apps/` on the Deployer. Typical names are `Splunk_ML_Toolkit`, `Splunk_SA_Scientific_Python_linux_x86_64`, `Splunk_Security_Essentials` and `oai`; verify the exact names in the archives. Use version-appropriate PSC architecture. Do not merge incompatible package versions or remove existing apps without a migration plan.

```bash
# On the Deployer, after staging and review. Example for OAI only.
mkdir -p /srv/offline/staging
tar -xzf /srv/offline/splunk-ai/local-ai-assistant.spl -C /srv/offline/staging
# For a new app only; review existing target before copying.
cp -a /srv/offline/staging/oai /opt/splunk/etc/shcluster/apps/
chown -R splunk:splunk /opt/splunk/etc/shcluster/apps/oai
```

Repeat the reviewed staging procedure for PSC, AITK and SSE. Install on the search tier according to vendor distributed deployment requirements; assess any search-peer dependency separately. Do not push AI credentials to indexers.

For the customized OAI app only, if centrally managed `default/` and `local/` files must retain their respective directories, merge this stanza into the Deployer's `oai/local/app.conf`:

```ini
[shclustering]
deployer_push_mode = full
```

Full push distributes both configuration layers separately. It can affect conflicting member-local settings; review the installed Splunk version's push and merge behavior, and back up first. Do not apply full mode indiscriminately to ES, SSE, PSC or AITK, particularly where UI-created knowledge objects or models exist.

```bash
# On the Deployer; target an actual SHC member management endpoint.
/opt/splunk/bin/splunk apply shcluster-bundle \
  -target https://sh-member.example.internal:8089 \
  -preserve-lookups true
```

This evaluates the entire SHC bundle. Plan for potential rolling restarts and recheck captain, members and KV Store health. The Deployer does not send inference requests on behalf of members.

## 5. Internal model endpoint

An example configuration uses LiteLLM to expose an OpenAI-compatible API and vLLM to serve a model inside the trusted network. Obtain the actual API hostname, model alias, credentials, CA chain and limits from the inference administrator. No model downloads are necessary on the search heads when consuming an existing internal endpoint.

| Setting | Example |
|---|---|
| Gateway | `https://llm-gateway.example.internal` |
| Base URL | `https://llm-gateway.example.internal/v1` |
| Chat endpoint | `https://llm-gateway.example.internal/v1/chat/completions` |
| Model alias | `local-qwen3.8` |
| AITK connection name | `LiteLLM_SOC` |
| Request timeout | 120 seconds (initial example) |
| Maximum output tokens | 1024 (initial example) |
| Maximum result rows | 5–10 (initial example) |

Set DNS and firewall rules for every eligible search head; the inference gateway must be reachable without public internet. Confirm correct destination IP and virtual host, not merely TCP connectivity. Install the verified CA chain through the OS trust store or the app's supported CA configuration. For example, on Ubuntu use `update-ca-certificates` after importing an approved CA, or on Oracle Linux use `update-ca-trust extract`. Python HTTP clients may have independent trust stores.

### API connectivity test

Run on each search head, preferably as the Splunk service account. Use a restricted test key, and do not paste it into shell history or logs.

```bash
HOST=llm-gateway.example.internal
getent ahostsv4 "$HOST"
openssl s_client -connect "$HOST:443" -servername "$HOST" \
  -verify_hostname "$HOST" -verify_return_error </dev/null
read -rsp 'Test API key: ' API_KEY; echo
curl -sS --fail-with-body --connect-timeout 10 --max-time 120 \
  "https://$HOST/v1/chat/completions" \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"local-qwen3.8","messages":[{"role":"user","content":"Return exactly LLM_CONNECTION_OK"}],"stream":false}'
unset API_KEY
```

Expected: HTTP 200 and a JSON response with `choices[0].message.content`. Use approved secret injection in production rather than command-line keys. Avoid verbose traces with real authorization headers. Never permanently bypass TLS verification.

| Symptom | Investigation |
|---|---|
| DNS timeout or wrong IP | DNS records, split DNS, resolver and hosts file |
| TCP timeout | Routing, firewall and listener |
| Fake Kubernetes certificate plus HTML 404 | Ingress host, destination IP, TLS secret and path routing |
| Unknown CA | Trusted CA and complete certificate chain |
| 401/403 | Key, permission, model access |
| 404 JSON | API path/model routing; inspect response |
| 429/5xx | Gateway limits, upstream health and capacity |

## 6. Configure AITK

In AI Toolkit, open **Connections** (older versions: Connection Management), add an LLM connection and select **Custom LLM**. Set the example connection name `LiteLLM_SOC`, the complete chat-completions endpoint, model alias and approved API key. Use the available timeout, token and row-limit settings if supported by the installed version. Test and save the connection. The full endpoint is used for the documented Custom LLM workflow; verify your version's UI field semantics before adding URL suffixes.

```spl
| makeresults
| ai connection="LiteLLM_SOC" prompt="Return exactly AITK_CONNECTION_OK"
```

Configure role access for using and administering connections according to the installed version. In SHC, use the supported connection storage/replication mechanism and test each member directly. Do not assume a UI-created secret can be copied in a .conf file. Never distribute `splunk.secret` or decrypted credentials in an app bundle. The example guide does not establish the exact credential replication mechanism for every AITK release.

If `No module named httpx` appears, verify AITK, PSC and the active Python runtime against the release dependency matrix. Do not install arbitrary Python packages into Splunk's bundled Python to mask incompatible versions.

## 7. Configure Local AI Assistant (OAI)

Stock OAI 1.0.2 calls Ollama's `/api/generate`. An OpenAI-only gateway requires a compatible adapter or a reviewed local patch that changes the request and response schema as well as the URL. The example below applies to the supplied customized `oai.py`, not stock OAI. The modified code supports `api_type`, `default_model`, `verify`, `ca_bundle` and the `OAI_API_KEY` environment variable. The three-document package does not redistribute that Python patch.

For SHC, place the reviewed patch in `etc/shcluster/apps/oai/bin/oai.py` on the Deployer and merge these settings into `oai/local/oai.conf`. For standalone, use `etc/apps/oai/local/oai.conf`.

```ini
[ollama]
api_type = openai
base_url = https://llm-gateway.example.internal/v1
api_key =
default_model = local-qwen3.8
timeout = 120
verify = true
# Set to a validated CA bundle if required:
# ca_bundle = /etc/ssl/certs/ca-certificates.crt
splunk_verify = true
log_level = INFO
```

Provide `OAI_API_KEY` using the site's approved service-secret injection mechanism, available to the actual Splunk process on each member. The customized command prefers this variable over the file value. It must not be committed to Git or placed in the bundle. Confirm the runtime inherits it without printing it; use least privilege and rotate exposed keys. Keep the original app defaults free of real credentials. The stock app's setup controller was not patched, so GUI model discovery/setup may still use Ollama and may overwrite settings. Prefer controlled file-based configuration for this customized deployment.

```spl
| makeresults
| oai prompt="Return exactly OAI_CONNECTION_OK"
| table response status_code error
```

```spl
| makeresults
| eval _raw="Synthetic test event"
| oai debug=true prompt="Summarize evidence"
| table payload
```

Keep `web_search` and `persist` disabled for initial tests. Inspect debug output only with synthetic data. OAI is custom code: review command execution locality, access controls, secrets, logging and upgrade compatibility before production use.

## 8. Configure and validate SSE / CIM

Install a compatible SSE package on the ES search tier. Verify that lookup definitions and custom commands are shared with the intended app context and SOC roles. In an air gap, transfer approved catalog and MITRE updates offline; optional live content services may be unavailable. Do not assume every SSE feature works offline.

```spl
| rest splunk_server=local /servicesNS/-/-/data/transforms/lookups count=0
| search title="*mitre*"
| table title filename collection eai:acl.app eai:acl.sharing
```

```spl
| inputlookup mitre_detections
| head 5
| table TechniqueIdCombined Data_Component
```

```spl
| inputlookup mitre_attack_lookup
| head 5
| fieldsummary
| table field count
```

`mitre_attack_lookup` is the verified ES lookup definition in the source environment; `mitre_attack` is its collection name. Confirm actual schema and content rather than assuming the lookup is populated. For CIM:

```spl
| tstats summariesonly=false count FROM datamodel=Authentication.Authentication WHERE earliest=-24h BY Authentication.action
```

## 9. Acceptance checklist and rollback

- Verify SHC health, effective configuration, approved package versions and Python dependencies on every member.
- Test DNS, TLS and inference independently on each member; confirm both SPL commands work.
- Verify roles, connection access, lookup content, CIM population and search-command locality.
- Compare the same synthetic evidence in AITK and OAI. Confirm output fields, error handling and bounded request volume.
- Verify no external egress, including optional web search, hosted LLMs, content updates and telemetry subject to organizational policy. Avoid agents or external tools until their offline requirements are independently validated.
- Start ad hoc, then schedule only selected low-volume use cases. Monitor gateway latency, tokens, errors and Splunk scheduler impact.
- On failure, disable newly scheduled searches; restore approved prior Deployer app versions and configurations using the supported bundle process. Restore knowledge objects, KV data or credentials only using their approved backup procedure. Revalidate cluster health and existing ES detections.

See [README](README.md) for sources and [USE_CASES](USE_CASES.md) for the SPL library. These procedures are deployment guidance, not a completed installation or live certification.
