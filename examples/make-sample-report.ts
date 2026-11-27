// Generates examples/sample-report.html from a fake org so the README can show a real report.
// Run: npx tsx examples/make-sample-report.ts
import { writeFileSync } from 'node:fs';
import { DEFAULT_CONTEXT, QueryRunner, runChecks } from '../src/checks/index.js';
import { renderHtml } from '../src/report/html.js';

const old = new Date(Date.now() - 180 * 86400000).toISOString();
const admins = Array.from({ length: 9 }, (_, i) => ({
  AssigneeId: `005${i}`,
  Assignee: { Username: `admin${i + 1}@acme.example` },
  PermissionSet: { Label: 'System Administrator', IsOwnedByProfile: true, Profile: { Name: 'System Administrator' } },
}));

const routes: Array<[RegExp, unknown[]]> = [
  [/FROM User WHERE/, [{ Username: 'former.contractor@acme.example', LastLoginDate: old }]],
  [/PermissionsModifyAllData = true/, admins],
  [/PermissionsViewAllData = true/, admins.slice(0, 3)],
  [/FROM OauthToken/, [{ AppName: 'Legacy Data Export', LastUsedDate: old }, { AppName: 'Legacy Data Export', LastUsedDate: null }]],
  [/FROM ConnectedApplication/, [{ Name: 'Legacy Data Export', OptionsAllowAdminApprovedUsersOnly: false }]],
  [/FROM EntityDefinition/, [{ QualifiedApiName: 'Account', InternalSharingModel: 'ReadWrite', ExternalSharingModel: 'Private' }]],
  [/FROM BotDefinition/, [{ Id: '0Xx1', DeveloperName: 'Service_Agent', MasterLabel: 'Customer Service Agent', AgentType: 'ExternalCopilot', BotUserId: '005AGENT', BotUser: { Username: 'agent@acme.example', Profile: { Name: 'Einstein Agent User' } } }]],
  [/FROM PermissionSetAssignment WHERE AssigneeId/, [{ AssigneeId: '005AGENT', PermissionSetId: '0PSAGENT', PermissionSet: { Label: 'Agent Full Access', PermissionsViewAllData: true } }]],
  [/FROM ObjectPermissions WHERE ParentId IN/, [{ ParentId: '0PSAGENT', SobjectType: 'Contact', PermissionsViewAllRecords: false, PermissionsModifyAllRecords: false, PermissionsDelete: true }]],
  [/FROM NamedCredential/, [{ DeveloperName: 'OpenAI_Direct', Endpoint: 'https://api.openai.com' }]],
  [/FROM ApexClass/, [{ Name: 'CaseSummaryService', Body: "req.setEndpoint('https://api.openai.com/v1/chat/completions');" }]],
];

const promptTemplates = [
  {
    fullName: 'Case_Reply',
    masterLabel: 'Case Reply Draft',
    templateVersions: {
      content: 'Reply to {!$Input:Customer.Name} about case {!$Input:Customer.Case_Number__c}. Verify identity with SSN {!$Input:Customer.SSN__c} and birth date {!$Input:Customer.Birthdate}.',
      inputs: { apiName: 'Customer', definition: 'SOBJECT://Contact' },
    },
  },
];

const fake: QueryRunner = {
  async query<T extends Record<string, unknown>>(soql: string) {
    return (routes.find(([re]) => re.test(soql))?.[1] ?? []) as T[];
  },
  async toolingQuery<T extends Record<string, unknown>>() {
    return [] as T[];
  },
  async listMetadata() {
    return promptTemplates.map((t) => t.fullName);
  },
  async readMetadata(_type: string, names: string[]) {
    return promptTemplates.filter((t) => names.includes(t.fullName));
  },
};

const results = await runChecks(fake, DEFAULT_CONTEXT);
writeFileSync(new URL('./sample-report.html', import.meta.url), renderHtml(results, 'admin@acme.example (sample data)'));
console.log('Wrote examples/sample-report.html');
