# AI-enabled Security Operations with Splunk

## Overview

Splunk Enterprise Security (ES) provides detection engineering, findings, risk-based alerting (RBA), investigation and security analytics. AI Toolkit (AITK) and Local AI Assistant add natural-language analysis to SPL workflows. Splunk Security Essentials (SSE) supplies detection content and MITRE ATT&CK reference data. The Common Information Model (CIM) provides normalized telemetry across technology sources.

These components support on-premises SOC workflows with an internally hosted language model, including deployments with no external internet access. Local inference does not automatically grant a model access to Splunk data: SPL must explicitly retrieve and pass relevant context.

## Components and capabilities

| Component | Role | Examples |
|---|---|---|
| Splunk Enterprise Security | Security analytics and investigation | Detections, findings, RBA, incident triage |
| AI Toolkit (formerly MLTK) | Official Splunk machine learning and generative AI app | `ai`, `fit`, `apply`, multi-chain prompting |
| Local AI Assistant for Splunk | Separate third-party application | `oai`, text and event analysis |
| Security Essentials | Security content and reference material | MITRE lookups, detection catalog, telemetry guidance |
| CIM | Common telemetry schema | Authentication, Network Traffic, Endpoint, Web, IDS |
| LiteLLM (example gateway) | OpenAI-compatible API and routing | Authentication, model aliases, request management |
| vLLM (example backend) | Model inference server | Internal model serving |

Local AI Assistant is not the official Splunk AI Assistant product. Its original version 1.0.2 uses Ollama-native requests; the locally modified `oai.py` reviewed for this guide supports an OpenAI-compatible endpoint. This customization is not an official vendor feature and requires maintenance.

## Architecture

```mermaid
flowchart TD
    ES[Enterprise Security detections and findings] --> SPL[SPL context selection and aggregation]
    CIM[CIM data models] --> SPL
    SSE[SSE and MITRE reference content] --> SPL
    SPL --> AITK[AITK: ai / fit / apply]
    SPL --> OAI[Local AI Assistant: oai]
    AITK --> GW[Internal LiteLLM gateway]
    OAI --> GW
    GW --> LLM[vLLM or approved local inference backend]
    LLM --> REVIEW[Analyst review and validated enrichment]
```

`fit` and `apply` execute statistical ML in the toolkit, rather than sending training data to the LLM gateway. Only the generative AI portions use the remote inference endpoint.

## AITK vs. Local AI Assistant

| Capability | AITK | Local AI Assistant (customized) |
|---|---|---|
| SPL command | `ai` | `oai` |
| LLM connections | Managed connection, including Custom LLM | `oai.conf`; Ollama or customized OpenAI API |
| Input | Explicit `{field}` references in a prompt | Prompt plus `_raw` evidence |
| Result | `ai_result_1`, subsequent numbered fields | `response`, `status_code`, `error`; may modify `_raw` |
| Statistical ML | `fit`, `apply` and model management | No native equivalent |
| Multi-step reasoning | Chain `ai` commands | Reconstruct `_raw` between calls |
| SSE/MITRE context | Explicit SPL lookup enrichment | Explicit SPL lookup enrichment |
| JSON extraction | Prompt, then `spath` and validation | Prompt, then `spath` and validation |
| Debugging | Connection test and search results | `debug=true` payload inspection in the reviewed code |
| Maintenance | Follow vendor dependency and support matrix | Maintain and retest local customization |

Both tools can use the same model. Their difference is primarily the SPL interface, workflow integration and ML functionality, not inherent model intelligence. Neither automatically searches all ES or SSE knowledge.

### AITK example: field-based analysis

```spl
| makeresults
| eval evidence="Synthetic evidence: 40 failed privileged logins followed by one success."
| ai connection="LiteLLM_SOC" prompt="Assess {evidence}. Separate observed facts, hypotheses and investigation steps."
| table evidence ai_result_1
```

### OAI example: event-text analysis

```spl
| makeresults
| eval _raw="Synthetic evidence: 40 failed privileged logins followed by one success."
| oai prompt="Separate observed facts, hypotheses and investigation steps."
| table response status_code error
```

### SSE example: reference context without live security events

```spl
| inputlookup mitre_detections
| eval technique=mvindex(split(TechniqueIdCombined,"."),0)
| search technique="T1078"
| lookup mitre_data_sources Data_Component OUTPUT Description Data_Source
| stats values(Data_Source) as sources by technique
| where mvcount(sources)>0
| eval sources=mvjoin(sources,"; ")
| ai connection="LiteLLM_SOC" prompt="For {technique}, use these reference data sources: {sources}. Recommend telemetry onboarding and validation steps."
```

## Example configuration

| Parameter | Example value |
|---|---|
| AITK connection | `LiteLLM_SOC` |
| API model alias | `local-qwen3.8` |
| Alternative illustrative model alias | `soc-instruct` |
| Internal API base | `https://llm-gateway.example.internal/v1` |
| Chat completion URL | `https://llm-gateway.example.internal/v1/chat/completions` |
| Authentication | Bearer API key supplied via approved secret handling |
| TLS | Validated internal or public CA chain |

Model aliases are defined by the gateway administrator; they are not necessarily the underlying model's published name. A gateway may route a model alias to Qwen or another approved instruction-tuned model.

## Recommended SOC applications

- Detection engineering and quality assurance before detections are enabled.
- MITRE-informed telemetry onboarding and SSE catalog prioritization.
- Finding triage, RBA timeline summarization and threat hunting.
- Statistical anomaly detection with natural-language explanation.
- Structured enrichment for ES or SOAR, subject to validation and approval.
- Security reporting grounded in actual SPL results.

Start with synthetic examples or reference-only lookups in low-volume labs. Operational searches need working CIM mappings and appropriate data access. Absence of search results is not proof of absence of threats.

## Air-gapped operation and governance

Use an internal DNS, trusted TLS, offline application packages and an approved inference gateway. Disable external web-search functionality, external providers and internet-dependent integrations. Import reviewed SSE content updates through the approved offline transfer process. A local LLM does not imply every optional AITK or SSE feature works offline; verify dependencies and features separately. Do not send credentials or regulated customer information into prompts. Treat log and lookup text as untrusted evidence, limit rows and context size, and restrict users' ability to create connections. AI suggestions must not independently trigger blocking or account changes.

## Documentation

- [Installation and deployment](INSTALLATION.md)
- [SOC use cases and SPL library](USE_CASES.md)

## References

- [Splunk AI Toolkit 6.2 installation](https://help.splunk.com/en/splunk-cloud-platform/apply-machine-learning/use-ai-toolkit/6.2.0/install-and-upgrade-the-ai-toolkit/install-the-ai-toolkit)
- [AITK version dependencies](https://help.splunk.com/en/splunk-enterprise/apply-machine-learning/use-ai-toolkit/6.2.0/install-and-upgrade-the-ai-toolkit/splunk-ai-toolkit-version-dependencies)
- [AITK connections](https://help.splunk.com/en/splunk-enterprise/apply-machine-learning/use-ai-toolkit/6.2.0/ai-toolkit-connections-containers-and-agents/connections-in-the-ai-toolkit)
- [AITK ai command](https://help.splunk.com/en/splunk-enterprise/apply-machine-learning/use-ai-toolkit/6.2.0/ai-toolkit-commands-macros-and-visualizations/about-the-ai-command)
- [Splunk Lantern: Leveraging generative AI capability in security operations](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Leveraging_generative_AI_capability_in_security_operations_with_the_AITK)
- [Security Essentials on Splunkbase](https://splunkbase.splunk.com/app/3435/)
- [SSE custom search commands](https://help.splunk.com/en/splunk-enterprise-security-8/security-essentials/use-splunk-security-essentials/3.7/get-started-using-splunk-security-essentials/custom-search-commands-for-splunk-security-essentials)
- [CIM data model fields](https://help.splunk.com/en/splunk-enterprise/common-information-model/6.1/data-models/cim-fields-per-associated-data-model)
- [Local AI Assistant for Splunk](https://community.splunk.com/t5/c-oqeym24965/Local%2BAI%2BAssistant%2Bfor%2BSplunk/pd-p/8374)

The SPL library is adapted from the supplied ES SOC AI use-case guide and the reviewed customized `oai.py`. Installation guidance incorporates vendor documentation and operational recommendations. Examples have not been executed against a live Splunk deployment; confirm versions, permissions, lookup schema, data availability and actual outputs before production use.
