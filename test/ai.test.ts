import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ALL_CHECKS, DEFAULT_CONTEXT, QueryRunner, runChecks } from '../src/checks/index.js';
import { agentAccessCheck, isCustomerFacing } from '../src/checks/ai/agentAccess.js';
import { classifyFieldName, extractMergeFields, promptDataExposureCheck } from '../src/checks/ai/promptDataExposure.js';
import { detectProviders, shadowAiCheck } from '../src/checks/ai/shadowAi.js';

type Route = [RegExp, unknown[] | Error];

/** Fake org with SOQL, Tooling API and Metadata API. */
function fakeOrg(opts: {
  soql?: Route[];
  tooling?: Route[];
  metadata?: Record<string, Array<Record<string, unknown>>>;
}): QueryRunner {
  const answer = (routes: Route[] | undefined, soql: string): unknown[] => {
    for (const [re, rows] of routes ?? []) {
      if (re.test(soql)) {
        if (rows instanceof Error) throw rows;
        return rows;
      }
    }
    return [];
  };
  const runner: QueryRunner = {
    async query<T extends Record<string, unknown>>(soql: string) {
      return answer(opts.soql, soql) as T[];
    },
  };
  if (opts.tooling) {
    runner.toolingQuery = async <T extends Record<string, unknown>>(soql: string) => answer(opts.tooling, soql) as T[];
  }
  if (opts.metadata) {
    const md = opts.metadata;
    runner.listMetadata = async (type: string) => (md[type] ?? []).map((c) => String(c.fullName));
    runner.readMetadata = async (type: string, names: string[]) => (md[type] ?? []).filter((c) => names.includes(String(c.fullName)));
  }
  return runner;
}

// ---------------------------------------------------------------------------
// Agent access
// ---------------------------------------------------------------------------

test('customer-facing detection', () => {
  assert.equal(isCustomerFacing('ExternalCopilot'), true);
  assert.equal(isCustomerFacing('AgentforceServiceAgent'), true);
  assert.equal(isCustomerFacing(null), true, 'Classic Einstein Bots are customer-facing');
  assert.equal(isCustomerFacing('InternalCopilot'), false);
  assert.equal(isCustomerFacing('AgentforceEmployeeAgent'), false);
});

test('flags an over-permissioned customer-facing agent', async () => {
  const q = fakeOrg({
    soql: [
      [
        /FROM BotDefinition/,
        [
          { Id: '0Xx1', DeveloperName: 'Service_Agent', MasterLabel: 'Service Agent', AgentType: 'ExternalCopilot', BotUserId: '005A', BotUser: { Username: 'agent@acme.com', Profile: { Name: 'Einstein Agent User' } } },
          { Id: '0Xx2', DeveloperName: 'Helper', MasterLabel: 'Employee Helper', AgentType: 'InternalCopilot', BotUserId: null },
        ],
      ],
      [/FROM PermissionSetAssignment/, [{ AssigneeId: '005A', PermissionSetId: '0PS1', PermissionSet: { Label: 'Agent Superpowers', PermissionsModifyAllData: true, PermissionsViewAllData: false } }]],
      [
        /FROM ObjectPermissions/,
        [
          { ParentId: '0PS1', SobjectType: 'Case', PermissionsViewAllRecords: true, PermissionsModifyAllRecords: false, PermissionsDelete: false },
          { ParentId: '0PS1', SobjectType: 'Contact', PermissionsViewAllRecords: false, PermissionsModifyAllRecords: false, PermissionsDelete: true },
        ],
      ],
    ],
  });
  const findings = await agentAccessCheck.run(q, DEFAULT_CONTEXT);
  const bySeverity = Object.fromEntries(findings.map((f) => [f.severity, f]));
  assert.match(bySeverity.critical.title, /Customer-facing agent "Service Agent" runs with org-wide access \(Modify All Data\)/);
  assert.deepEqual(bySeverity.high.affected, ['Case (View All)']);
  assert.deepEqual(bySeverity.medium.affected, ['Contact']);
  assert.deepEqual(bySeverity.info.affected, ['Employee Helper']);
});

test('internal agents with admin profiles are high, not critical', async () => {
  const q = fakeOrg({
    soql: [
      [/FROM BotDefinition/, [{ Id: '0Xx3', DeveloperName: 'Ops', MasterLabel: 'Ops Agent', AgentType: 'InternalCopilot', BotUserId: '005B', BotUser: { Username: 'ops@acme.com', Profile: { Name: 'System Administrator' } } }]],
      [/FROM PermissionSetAssignment/, [{ AssigneeId: '005B', PermissionSetId: '0PS2', PermissionSet: { Label: 'Admin profile', PermissionsModifyAllData: false, PermissionsViewAllData: false } }]],
    ],
  });
  const [finding] = await agentAccessCheck.run(q, DEFAULT_CONTEXT);
  assert.equal(finding.severity, 'high');
  assert.match(finding.title, /System Administrator profile/);
});

test('falls back when AgentType does not exist, and reports when agents are off', async () => {
  const noAgentType = fakeOrg({
    soql: [
      [/AgentType/, new Error("No such column 'AgentType' on entity 'BotDefinition'")],
      [/FROM BotDefinition/, [{ Id: '0Xx4', DeveloperName: 'Bot', MasterLabel: 'Classic Bot', BotUserId: '005C', BotUser: { Username: 'bot@acme.com', Profile: { Name: 'Chatbot' } } }]],
      [/FROM PermissionSetAssignment/, [{ AssigneeId: '005C', PermissionSetId: '0PS3', PermissionSet: { Label: 'Bot', PermissionsViewAllData: true } }]],
    ],
  });
  const [finding] = await agentAccessCheck.run(noAgentType, DEFAULT_CONTEXT);
  assert.equal(finding.severity, 'critical', 'Classic bots are treated as customer-facing');

  const off = fakeOrg({ soql: [[/FROM BotDefinition/, new Error('sObject type BotDefinition is not supported')]] });
  const [info] = await agentAccessCheck.run(off, DEFAULT_CONTEXT);
  assert.equal(info.severity, 'info');
  assert.match(info.title, /not enabled/);
});

// ---------------------------------------------------------------------------
// Prompt templates
// ---------------------------------------------------------------------------

test('field names are classified by what they likely hold', () => {
  assert.equal(classifyFieldName('SSN__c')?.kind, 'Government ID');
  assert.equal(classifyFieldName('Birthdate')?.kind, 'Date of birth');
  assert.equal(classifyFieldName('Account.Annual_Income__c')?.kind, 'Financial');
  assert.equal(classifyFieldName('Primary_Diagnosis__c')?.kind, 'Health');
  assert.equal(classifyFieldName('Bank_Account_Number__c')?.kind, 'Financial account');
  assert.equal(classifyFieldName('ApiKey__c')?.kind, 'Credential');
  assert.equal(classifyFieldName('Name'), null);
  assert.equal(classifyFieldName('Description'), null);
  assert.equal(classifyFieldName('Dobson_Region__c'), null, 'dob only matches as a whole word');
});

test('merge fields are read from prompt template text', () => {
  const fields = extractMergeFields('Hi {!$Input:Contact.FirstName}, your case {!$RecordSnapshot:Case.CaseNumber} and {!$Input:Contact.Account.Name}.');
  assert.deepEqual(fields, [
    { variable: 'Contact', path: 'FirstName' },
    { variable: 'Case', path: 'CaseNumber' },
    { variable: 'Contact', path: 'Account.Name' },
  ]);
});

test('flags prompt templates that send sensitive fields to the LLM', async () => {
  const q = fakeOrg({
    soql: [
      [
        /FROM FieldDefinition WHERE EntityDefinition.QualifiedApiName = 'Contact'/,
        [
          { QualifiedApiName: 'Email', SecurityClassification: 'Internal', ComplianceGroup: 'PII;GDPR' },
          { QualifiedApiName: 'Name', SecurityClassification: 'Public', ComplianceGroup: null },
        ],
      ],
    ],
    metadata: {
      GenAiPromptTemplate: [
        {
          fullName: 'Patient_Followup',
          masterLabel: 'Patient Follow-up Email',
          templateVersions: {
            status: 'Published',
            content:
              'Write to {!$Input:Patient.Name} ({!$Input:Patient.Email}, SSN {!$Input:Patient.SSN__c}, born {!$Input:Patient.Birthdate}). ' +
              'Mention income {!$RecordSnapshot:Case.Account.Annual_Income__c}.',
            inputs: { apiName: 'Patient', definition: 'SOBJECT://Contact' },
            templateDataProviders: [{ definition: 'apex://PatientHistory' }],
          },
        },
        { fullName: 'Safe', masterLabel: 'Safe Summary', templateVersions: [{ content: 'Summarize {!$Input:Account.Name}.', inputs: [] }] },
      ],
    },
  });
  const findings = await promptDataExposureCheck.run(q, DEFAULT_CONTEXT);
  const main = findings.find((f) => f.title.includes('Patient Follow-up Email'))!;
  assert.equal(main.severity, 'high');
  assert.deepEqual(main.affected, [
    'Case.Account.Annual_Income__c (Financial)',
    'Contact.Birthdate (Date of birth)',
    'Contact.Email (Classified Internal, PII;GDPR)',
    'Contact.SSN__c (Government ID)',
  ]);
  assert.ok(!findings.some((f) => f.title.includes('Safe Summary')));
  const grounding = findings.find((f) => f.severity === 'info')!;
  assert.deepEqual(grounding.affected, ['Patient Follow-up Email: apex://PatientHistory']);
});

test('prompt template check is skipped without Metadata API access', async () => {
  const results = await runChecks(fakeOrg({}), DEFAULT_CONTEXT, [promptDataExposureCheck]);
  assert.equal(results[0].status, 'skipped');
  assert.match(results[0].skippedReason ?? '', /Metadata API/);
});

// ---------------------------------------------------------------------------
// Shadow AI
// ---------------------------------------------------------------------------

test('provider detection', () => {
  assert.deepEqual(detectProviders('https://api.openai.com/v1/chat/completions'), ['OpenAI']);
  assert.deepEqual(detectProviders('https://acme-prod.openai.azure.com/openai/deployments/gpt'), ['Azure OpenAI']);
  assert.deepEqual(detectProviders('https://bedrock-runtime.us-east-1.amazonaws.com'), ['Amazon Bedrock']);
  assert.deepEqual(detectProviders('https://example.com'), []);
  assert.deepEqual(detectProviders(null), []);
});

test('finds direct AI connections in settings, Apex and CSP', async () => {
  const q = fakeOrg({
    tooling: [[/FROM RemoteProxy/, [{ SiteName: 'OpenAI', EndpointUrl: 'https://api.openai.com', IsActive: true }, { SiteName: 'Maps', EndpointUrl: 'https://maps.example.com', IsActive: true }]]],
    soql: [
      [/FROM NamedCredential/, [{ DeveloperName: 'Claude', Endpoint: 'https://api.anthropic.com' }]],
      [
        /FROM ApexClass/,
        [
          { Name: 'CaseSummarizer', Body: "req.setEndpoint('https://api.anthropic.com/v1/messages');" },
          { Name: 'AccountService', Body: 'public class AccountService {}' },
        ],
      ],
      [/FROM CspTrustedSite/, [{ DeveloperName: 'Gemini', EndpointUrl: 'https://generativelanguage.googleapis.com', IsActive: false }]],
    ],
  });
  const findings = await shadowAiCheck.run(q, DEFAULT_CONTEXT);
  assert.deepEqual(findings.map((f) => f.severity), ['high', 'high', 'medium']);
  assert.deepEqual(findings[0].affected, ['Named Credential "Claude" → Anthropic', 'Remote Site "OpenAI" → OpenAI']);
  assert.deepEqual(findings[1].affected, ['CaseSummarizer → Anthropic']);
  assert.deepEqual(findings[2].affected, ['CSP Trusted Site "Gemini" → Google Gemini (inactive)']);
});

test('shadow AI check is skipped when nothing can be read, and passes when clean', async () => {
  const denied = new Error('INSUFFICIENT_ACCESS');
  const blocked = fakeOrg({ soql: [[/./, denied]], tooling: [[/./, denied]] });
  const [skipped] = await runChecks(blocked, DEFAULT_CONTEXT, [shadowAiCheck]);
  assert.equal(skipped.status, 'skipped');

  const [clean] = await runChecks(fakeOrg({ tooling: [] }), DEFAULT_CONTEXT, [shadowAiCheck]);
  assert.equal(clean.status, 'passed');
});

test('every check has a category, and there are three AI checks', () => {
  assert.ok(ALL_CHECKS.every((c) => c.category === 'access' || c.category === 'ai'));
  assert.deepEqual(ALL_CHECKS.filter((c) => c.category === 'ai').map((c) => c.id), ['ai-agent-access', 'ai-prompt-data', 'ai-shadow']);
});
