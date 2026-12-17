# Scanning Guide

This guide explains how compliance scanning works in the `security.compliance_windows` collection, covering scanner backends, SCAP content distribution, output formats, and normalization requirements.

## Table of Contents

- [Scanner Backends](#scanner-backends)
- [DISA SCC Scanner](#disa-scc-scanner)
- [infra.windows_ops Scanner](#infrawindows_ops-scanner)
- [PowerSTIG Scanner](#powerstig-scanner)
- [SCAP Benchmark Content](#scap-benchmark-content)
- [Output Formats](#output-formats)
- [Normalization Requirements](#normalization-requirements)
- [Scan Workflow](#scan-workflow)

## Scanner Backends

The collection supports three scanner backends, selected via the `scanner` variable:

| Scanner | Value | Certification | Use Case |
|---------|-------|---------------|----------|
| DISA SCC | `scc` (default) | Exact-version qualification required | Native DISA SCAP assessment |
| PowerSTIG | `powerstig` | Uncertified | PowerShell DSC environments (limited eval) |
| infra.windows_ops | `ansible` | Conformant | CIS hardening checks |

For detailed guidance on choosing between PowerSTIG and SCC, see the [Scanner Selection Guide](scanner-selection-guide.md).

Set the scanner in playbook extra_vars or Controller JT variables:

```yaml
- name: Scan with specific scanner
  hosts: windows
  vars:
    scanner: scc  # or 'ansible' or 'powerstig'
```

## DISA SCC Scanner

`run_scc.yml` performs an assessment in one job: execution-node preparation,
native Windows assessment, then per-host normalization through the existing
`normalize_xccdf` module. It does not remediate the target.

The authoritative artifact manifest is [`vars/scc_artifacts.yml`](../vars/scc_artifacts.yml).
It pins SCC 5.16, its published SHA256, the portable archive and executable,
and these native DISA SCAP packages:

| Windows Server | Build | Executable SCAP revision | Source rule definitions | Manual STIG reference |
| --- | --- | --- | --- | --- |
| 2019 | 17763 | V3R9 / 003.009 | 220 | V3R9, 282 rules |
| 2022 | 20348 | V2R11 / 002.011 | 216 | V2R11, 277 rules |
| 2025 | 26100 | V1R2 / 001.002 | 226 | V1R4, 291 rules |

These counts describe source definitions, not passing findings. Profile selection,
CPE applicability and the host's role determine the results. Executable SCAP
coverage is smaller than the full manual STIG. In particular, the published
2025 SCAP revision differs from the manual V1R4 revision. A successful scanner
run does not close the remaining manual or later-revision requirements.

### Acquisition and integrity

SCC binaries are acquired at runtime under ADR-038 and are never packaged in a
distributed EE. HTTPS downloads and explicitly staged files must match the
manifest. Existing cache files are verified on every use; age does not establish
integrity. Corrupt, missing offline, wrong-version and unsupported OS inputs fail
visibly. An empty checksum or a cross-version fallback is not supported.

Preparation uses a private unique workspace. Each target receives the verified
portable ZIP, which is verified again before extraction, and its own pinned
benchmark. Configuration and results use separate owned directories. Only the
native benchmark/version is enabled; CPE applicability remains enabled.

The result must contain exactly the requested benchmark, version, profile,
target identity and source rule IDs. Scanner exit status alone cannot establish
success. Missing, ambiguous, malformed, partial or foreign results fail. XCCDF
statuses are validated before normalization; manual/error/unknown outcomes do
not become PASS.

### Offline and normal operation

For a connected scan, the pinned scanner and any missing benchmark are downloaded
from DISA. For offline use, stage the outer bundle and the three exact benchmark
filenames from the manifest on the execution node:

```bash
ansible-playbook security.compliance_windows.run_scc -i inventory.yml \
  -e compliance_target_hosts=windows \
  -e scc_offline=true \
  -e scc_bundle_path=/srv/compliance/scc-5.16_Windows_bundle.zip \
  -e scap_content_ee_dir=/srv/compliance/scap \
  -e scc_evidence_dir=/srv/compliance/evidence
```

The evidence parent must already exist and be private. Set `scc_mac_level` to a
profile actually declared by the native source, for example `MAC-1_Classified`
(the default) or `MAC-3_Sensitive`. There is no fixed per-profile PASS count.

| Variable | Meaning |
| --- | --- |
| `compliance_target_hosts` | Nonempty inventory pattern; defaults to all non-localhost hosts. |
| `scc_bundle_path` | Optional pre-staged outer bundle; explicit missing/corrupt files fail. |
| `scc_cache_dir` | Optional read-only staging directory; default `/tmp/compliance-scc`. |
| `scc_offline` | Require local scanner and native benchmark staging; prohibit downloads. |
| `scap_content_ee_dir` | Benchmark staging directory; default `/usr/share/scap/windows`. |
| `scc_share_path` | Optional target-accessible directory containing the exact pinned `scc-5.16_Windows.zip` portable archive. Unpacked share trees are not executed. |
| `fetch_dest_dir` | Optional existing parent for the unique execution-node workspace. |
| `target_scc_dir`, `target_results_dir` | Optional existing target parents; caller-owned directories are preserved. |
| `scc_scan_timeout` | Native scan timeout in seconds; default 1200. |
| `scc_evidence_dir` | Optional existing parent for private current-run XML and provenance. |
| `scc_rules_metadata_files` | Optional mapping from OS year to independently version-matched rules metadata. No 2022 fallback is used. |
| `backstage_api_url`, `scan_id`, `ingest_token` | Optional HTTPS ingestion endpoint and per-scan credentials; token output is suppressed. |

`--check` validates target selection and native identity without acquiring,
extracting or running SCC, creating scan workspaces, or posting findings. It does
not claim that an actual scan or artifact qualification occurred.

### Results and cleanup

Each inventory identity is explicitly associated with its own validated result.
The shared normalizer retains the current CFF interface; the planned OCSF
migration is separate. Certification defaults to `uncertified`: a product name
alone is not evidence that this exact scanner/version/content scope is certified.

Every selected host must complete. Unreachable or failed hosts remain incomplete;
partial jobs never finalize ingestion or report overall success. Target-owned
workspaces are removed in `always`, followed by independent checks. Execution-node
staging is removed after final reconciliation, including failed jobs. Transport
loss can prevent target cleanup; that failure must be reported and the owned path
cleaned after connectivity returns. Caller-owned cache/share/input/evidence
parents are preserved. Requested evidence contains XML and provenance, never SCC
binaries or ingestion credentials.

## infra.windows_ops Scanner

The **infra.windows_ops** collection provides Ansible-native CIS hardening checks via the `windows_manage_cis` role. Results are conformant with CIS benchmarks but not CIS-certified.

### How It Works

1. **Execute tasks**: The `windows_manage_cis` role runs Ansible tasks on each Windows target, checking registry keys, policies, and services.

2. **Collect results**: Results are returned as structured facts in `windows_manage_cis_results`.

3. **Normalize**: The `normalize_cis_findings` role transforms results to CFF JSON.

### infra.windows_ops Output Format

The scanner returns a dict of findings:

```yaml
windows_manage_cis_results:
  - rule_id: "1.1.1"
    title: "Ensure 'Enforce password history' is set to '24 or more password(s)'"
    status: "pass"
    severity: "medium"
    actual_value: "24"
    expected_value: "24"
    check_type: "registry"
  - rule_id: "1.1.2"
    title: "Ensure 'Maximum password age' is set to '365 or fewer days, but not 0'"
    status: "fail"
    severity: "medium"
    actual_value: "0"
    expected_value: "365"
    check_type: "registry"
```

This format is normalized to CFF by `normalize_cis_findings`.

## PowerSTIG Scanner

**PowerSTIG** is a DSC-native STIG scanner using PowerShell Desired State Configuration modules. It is uncertified but useful for environments standardized on DSC.

### How It Works

1. **Install PowerSTIG**: The `normalize_powerstig` role installs PowerSTIG modules on targets via PowerShell Gallery.

2. **Run DSC scan**: PowerSTIG compiles and applies a DSC configuration in audit mode.

3. **Parse DSC output**: PowerSTIG produces a compliance report in JSON format.

4. **Normalize**: The role transforms PowerSTIG JSON to CFF.

### PowerSTIG Output Format

PowerSTIG returns a JSON array of findings:

```json
[
  {
    "VulnId": "V-254239",
    "RuleId": "SV-254239r958412_rule",
    "Severity": "CAT II",
    "Title": "The password history must be configured to 24 passwords remembered.",
    "Status": "Open",
    "ActualValue": "12",
    "ExpectedValue": "24"
  }
]
```

## SCAP Benchmark Content

SCAP benchmark content (XCCDF datastreams) is **freely redistributable** under DoD/DISA licensing. Datastreams are included in the execution environment and copied to targets at scan time.

### SCAP Content Location

EE path: `/usr/share/scap/windows/`

Content files:
- `U_MS_Windows_Server_2019_STIG_V3R2_XCCDF.xml`
- `U_MS_Windows_Server_2022_STIG_V2R7_XCCDF.xml`
- `U_MS_Windows_Server_2025_STIG_V1R1_XCCDF.xml`

Each datastream contains:
- Rule definitions (title, description, severity, fix_text)
- OVAL checks (registry keys, file permissions, service states)
- CCI references (NIST 800-53 control mappings)

### Datastream Size

Each datastream is approximately 5-8 MB compressed, 15-25 MB uncompressed. Copying datastreams to targets adds ~10 seconds to scan time for a 10-host inventory.

## Output Formats

All scanners normalize to **Common Findings Format (CFF)**, a standardized JSON schema for compliance results:

```json
{
  "scan_id": "scan-20250115-103000",
  "framework": "DISA_STIG",
  "version": "V2R7",
  "scanner": "scc",
  "certification_status": "uncertified",
  "findings": [
    {
      "rule_id": "V-254239",
      "title": "The password history must be configured to 24 passwords remembered.",
      "description": "...",
      "severity": "CAT_II",
      "status": "fail",
      "host": "win-server-01",
      "actual_value": "12",
      "expected_value": "24",
      "fix_text": "Set GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Password Policy > Enforce password history = 24",
      "stig_id": "V-254239",
      "cci": ["CCI-000200"]
    }
  ],
  "summary": {
    "total": 366,
    "pass": 298,
    "fail": 68,
    "not_applicable": 0
  }
}
```

## Normalization Requirements

Per ADR-030, all normalizer playbooks **MUST loop per-host** to prevent out-of-memory errors on execution nodes:

```yaml
- name: Normalize findings per host
  ansible.builtin.include_role:
    name: normalize_stig_findings
  loop: "{{ groups['windows'] }}"
  loop_control:
    loop_var: target_host
```

This ensures:
- Memory usage scales linearly with host count (not O(n²))
- Large inventories (100+ hosts) do not exhaust execution node RAM
- Failed hosts do not block processing of successful hosts

### Memory Footprint

Per-host normalization limits memory to:
- XCCDF parsing: ~50 MB per host (XML DOM parsing)
- CFF output: ~2-5 MB per host (366 findings × ~8 KB each)
- Total: ~55 MB per host

A 100-host scan consumes ~5.5 GB RAM on the execution node when run serially per-host, compared to 50+ GB if all hosts are processed in parallel.

## Scan Workflow

The full scan workflow for DISA STIG with SCC:

```
┌───────────────────────────────────────────────────────────────────────┐
│ Play 1: Scan targets (runs on Windows hosts)                         │
├───────────────────────────────────────────────────────────────────────┤
│ 1. Download SCC from dl.dod.cyber.mil (once per job, cached)         │
│ 2. Copy SCC binaries to each target (via WinRM)                      │
│ 3. Copy SCAP datastream from EE to each target                       │
│ 4. Run SCC on each target (oscap xccdf eval)                         │
│ 5. Fetch XCCDF result XML back to execution node                     │
│ 6. Cleanup SCC binaries and SCAP content from targets                │
└───────────────────────────────────────────────────────────────────────┘
                                ↓
┌───────────────────────────────────────────────────────────────────────┐
│ Play 2: Normalize results (runs on localhost)                        │
├───────────────────────────────────────────────────────────────────────┤
│ 1. Parse XCCDF XML per host (loop to prevent OOM)                    │
│ 2. Extract rule metadata from datastream                             │
│ 3. Map XCCDF IDs to STIG vulnerability IDs                           │
│ 4. Transform to CFF JSON                                             │
│ 5. Write compliance_report.json to execution node                    │
└───────────────────────────────────────────────────────────────────────┘
                                ↓
┌───────────────────────────────────────────────────────────────────────┐
│ Play 3: Push results (runs on localhost)                             │
├───────────────────────────────────────────────────────────────────────┤
│ 1. POST CFF JSON to Ansible Portal compliance backend                │
│ 2. Include per-scan security token (ADR-010)                         │
│ 3. Log summary to Controller job output                              │
└───────────────────────────────────────────────────────────────────────┘
```

The workflow is identical for CIS scanning, except:
- Step 1: No SCC download (infra.windows_ops is embedded)
- Step 4: Run `windows_manage_cis` role instead of SCC
- Step 5: Fetch structured dict instead of XCCDF XML
- Play 2: Use `normalize_cis_findings` instead of `normalize_stig_findings`
