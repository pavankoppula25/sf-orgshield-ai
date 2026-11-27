# OrgShield AI: Security & AI Risk Scanner for Salesforce

**A Salesforce CLI plugin that audits your org's security posture, including its AI agents, in one command.**

OrgShield AI runs read-only checks against a Salesforce org and gives you a scored report (0–100, grade A–F) showing who can access everything, which connected apps are wide open, what guest users can touch, where sharing defaults leak data and **what your Agentforce agents, prompt templates and AI integrations can expose**. It never changes anything in the org.

```bash
sf plugins install sf-orgshield-ai
sf orgshield scan --target-org prod
```

```
OrgShield AI report for admin@acme.example
Score: 0/100  Grade: F
Critical 2 | High 5 | Medium 3 | Low 0 | Info 1

CRITICAL: Customer-facing agent "Customer Service Agent" runs with org-wide access (View All Data)
  The agent runs as agent@acme.example (Einstein Agent User). Anything this user can read can end up in an AI answer...
  Fix: Give the agent its own minimum-access user. Remove Modify All Data and View All Data...

HIGH: Prompt template "Case Reply Draft" sends 2 sensitive field(s) to the LLM
    - Contact.Birthdate (Date of birth)
    - Contact.SSN__c (Government ID)
```

### HTML report

![OrgShield AI HTML security report showing grade, checks and findings](docs/images/sample-report.png)

*Sample report generated from demo data. The source file is [`examples/sample-report.html`](examples/sample-report.html).*

## Why

Most org breaches don't need a bug. They come from over-permissioned users, forgotten integration tokens and connected apps anyone can authorize. Salesforce Health Check covers session and password settings. OrgShield AI covers **who actually has access and through which door**, and it runs in CI so regressions get caught before release.

### Why AI security

Companies are switching on Agentforce agents and Prompt Builder faster than they review them. An agent answers with whatever its running user can read, so an agent running as an administrator can leak any record. A carefully worded customer message (prompt injection) can steer it to do so. Prompt templates merge record fields straight into the text sent to the model. Apex code and named credentials can send data to outside AI services and skip the Einstein Trust Layer entirely. OrgShield AI finds these gaps before an attacker or an auditor does.

## Checks

| Check | What it looks for | Severity |
|---|---|---|
| `privileged-permissions` | Active users holding Modify All Data, View All Data, Use Any API Client, Manage Users, Author Apex, Customize Application, Password Never Expires, above a threshold you set | critical → medium |
| `dormant-admins` | Users with Modify/View All Data who haven't logged in for N days | high |
| `connected-apps` | Connected apps open to self-authorization (worse when they have live tokens) and OAuth tokens unused for N days | high / medium |
| `guest-access` | Guest (unauthenticated) profiles with Edit, Delete, View All or Modify All on any object | critical / high |
| `sharing-defaults` | Sensitive objects set to Public Read/Write internally, or shared externally by default | medium / high |

### AI security checks

| Check | What it looks for | Severity |
|---|---|---|
| `ai-agent-access` | Agentforce agents and Einstein Bots whose running user has Modify All Data, View All Data or a System Administrator profile, View All or Modify All on objects, or Delete access. Customer-facing agents are rated higher than employee agents | critical → low |
| `ai-prompt-data` | Prompt Builder templates that merge sensitive fields (government IDs, health, payment, credentials, dates of birth, financial data, or fields classified as Confidential, Restricted or with a compliance category) into the prompt. Also lists templates grounded by Apex or Flow for review | high / medium / info |
| `ai-shadow` | Remote Site Settings, Named Credentials, Apex classes and CSP Trusted Sites that reach OpenAI, Azure OpenAI, Anthropic, Gemini, Vertex AI, Bedrock, Cohere, Mistral and other providers directly, bypassing the Einstein Trust Layer | high / medium |

Run only the AI checks with `--category ai`.

A check that can't run, for example because the running user lacks access to an object, is reported as **skipped** with the reason. The rest of the scan still completes.

## Usage

```bash
# Terminal report
sf orgshield scan --target-org prod

# Shareable HTML report
sf orgshield scan --target-org prod --format html --output-file orgshield-report.html

# Machine-readable output
sf orgshield scan --target-org prod --json

# Only the AI security checks
sf orgshield scan --target-org prod --category ai

# Fail a CI pipeline if anything high or critical is found
sf orgshield scan --target-org staging --fail-on high

# Tune thresholds and objects
sf orgshield scan --target-org prod --stale-days 60 --max-privileged-users 3 --objects Account,Case,Loan__c
```

| Flag | Default | Description |
|---|---|---|
| `--target-org` | required | Org alias or username |
| `--format` | `text` | `text` or `html` |
| `--output-file` | — | Write the report to a file |
| `--stale-days` | `90` | Inactivity window for users and tokens |
| `--max-privileged-users` | `5` | Holders allowed before a privileged permission is flagged |
| `--objects` | Account, Contact, Opportunity, Case, Lead | Objects whose sharing defaults are reviewed |
| `--category` | all | `access`, `ai`, or both |
| `--fail-on` | — | Exit code 1 at or above this severity |

### Use in CI (GitHub Actions)

```yaml
- run: npm install -g @salesforce/cli && sf plugins install sf-orgshield-ai
- run: sf org login sfdx-url --sfdx-url-file auth.txt --alias staging
- run: sf orgshield scan --target-org staging --fail-on high --format html --output-file orgshield.html
- uses: actions/upload-artifact@v4
  with: { name: orgshield-report, path: orgshield.html }
```

## Scoring

The score starts at 100 and loses points per finding: critical −20, high −10, medium −5, low −2, info 0. A = 90+, B = 80+, C = 70+, D = 60+, F below 60.

## Required access

The running user needs **View Setup and Configuration** and read access to `PermissionSetAssignment`, `User`, `OauthToken`, `ConnectedApplication`, `ObjectPermissions` and `EntityDefinition`. A System Administrator or a dedicated read-only audit user both work.

The AI checks also read `BotDefinition` (Agents must be enabled), prompt templates through the Metadata API (**Prompt Template Manager** permission), Remote Site Settings through the Tooling API, and `NamedCredential`, `CspTrustedSite` and `ApexClass`. Any AI check that can't read what it needs is reported as skipped, with the reason. An org without agents shows an informational note.

## Use as a library

```ts
import { runChecks, computeScore, DEFAULT_CONTEXT } from 'sf-orgshield-ai';

const results = await runChecks({ query: async (soql) => (await conn.autoFetchQuery(soql)).records }, DEFAULT_CONTEXT);
console.log(computeScore(results));
```

## Development

```bash
npm install
npm run build
npm test          # unit tests run against a fake org, no Salesforce login needed
sf plugins link . # try the command locally
```

Each check is a small module in `src/checks/` that implements `SecurityCheck`. To add a check, create the module, register it in `src/checks/index.ts` and add tests in `test/`.

## Roadmap

- [ ] Profiles and permission sets with "View All" or "Modify All" on sensitive objects
- [ ] Apex classes declared `without sharing` that are exposed to Experience Cloud
- [ ] Login IP range and session security policies on admin profiles
- [ ] SARIF output for GitHub code scanning
- [ ] Trend reports comparing two scans
- [ ] Agent actions (topics and actions) that update or delete data without a confirmation step
- [ ] Agents deployed to public Experience Cloud sites or unauthenticated messaging channels
- [ ] Einstein Trust Layer data masking settings
- [ ] `--ai-summary`: an LLM-written executive summary and fix plan, sending findings only, never org data

Contributions are welcome. Open an issue to discuss a new check.

## License

MIT © Pavan Koppula
