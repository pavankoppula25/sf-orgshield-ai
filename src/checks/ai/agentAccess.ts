import { Finding, SecurityCheck, Severity } from '../types.js';

interface AgentRow extends Record<string, unknown> {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  AgentType?: string | null;
  BotUserId: string | null;
  BotUser?: { Username?: string; Profile?: { Name?: string } | null } | null;
}

interface AssignmentRow extends Record<string, unknown> {
  AssigneeId: string;
  PermissionSetId: string;
  PermissionSet?: { Label?: string; PermissionsModifyAllData?: boolean; PermissionsViewAllData?: boolean };
}

interface ObjectPermRow extends Record<string, unknown> {
  ParentId: string;
  SobjectType: string;
  PermissionsViewAllRecords: boolean;
  PermissionsModifyAllRecords: boolean;
  PermissionsDelete: boolean;
}

const INTERNAL_TYPES = new Set(['internalcopilot', 'agentforceemployeeagent', 'employeeagent']);

/** Customer-facing agents talk to people outside the company, so their access matters most. */
export function isCustomerFacing(agentType: string | null | undefined): boolean {
  if (!agentType) return true; // classic Einstein Bots are customer-facing chatbots
  return !INTERNAL_TYPES.has(agentType.toLowerCase());
}

function quoteIds(ids: string[]): string {
  return ids.map((id) => `'${id.replace(/[^A-Za-z0-9]/g, '')}'`).join(',');
}

export const agentAccessCheck: SecurityCheck = {
  id: 'ai-agent-access',
  name: 'AI agent access (Agentforce and Einstein Bots)',
  category: 'ai',
  description: 'Checks what the user each AI agent runs as can see, change and delete.',
  async run(q) {
    let agents: AgentRow[];
    try {
      agents = await q.query<AgentRow>(
        'SELECT Id, DeveloperName, MasterLabel, AgentType, BotUserId, BotUser.Username, BotUser.Profile.Name FROM BotDefinition'
      );
    } catch {
      try {
        // Older API versions have no AgentType field.
        agents = await q.query<AgentRow>(
          'SELECT Id, DeveloperName, MasterLabel, BotUserId, BotUser.Username, BotUser.Profile.Name FROM BotDefinition'
        );
      } catch {
        return [
          {
            checkId: this.id,
            severity: 'info',
            title: 'Agents are not enabled in this org',
            detail: 'BotDefinition could not be queried, so there are no Agentforce agents or Einstein Bots to review.',
            recommendation: 'Run this check again after agents are enabled.',
          },
        ];
      }
    }

    const withUser = agents.filter((a) => a.BotUserId);
    if (agents.length === 0) {
      return [
        {
          checkId: this.id,
          severity: 'info',
          title: 'No AI agents found',
          detail: 'The org has no Agentforce agents or Einstein Bots.',
          recommendation: 'Nothing to do.',
        },
      ];
    }

    const findings: Finding[] = [];
    if (withUser.length < agents.length) {
      findings.push({
        checkId: this.id,
        severity: 'info',
        title: `${agents.length - withUser.length} agent(s) run as the signed-in user`,
        detail: 'Employee-facing agents act with the permissions of whoever is using them, so their access follows that user.',
        recommendation: 'Review the permissions of the users who can open these agents.',
        affected: agents.filter((a) => !a.BotUserId).map((a) => a.MasterLabel).sort(),
      });
    }
    if (withUser.length === 0) return findings;

    const userIds = [...new Set(withUser.map((a) => a.BotUserId as string))];
    const assignments = await q.query<AssignmentRow>(
      'SELECT AssigneeId, PermissionSetId, PermissionSet.Label, PermissionSet.PermissionsModifyAllData, PermissionSet.PermissionsViewAllData ' +
        `FROM PermissionSetAssignment WHERE AssigneeId IN (${quoteIds(userIds)})`
    );
    const permSetIds = [...new Set(assignments.map((a) => a.PermissionSetId))];
    const objectPerms = permSetIds.length
      ? await q.query<ObjectPermRow>(
          'SELECT ParentId, SobjectType, PermissionsViewAllRecords, PermissionsModifyAllRecords, PermissionsDelete FROM ObjectPermissions ' +
            `WHERE ParentId IN (${quoteIds(permSetIds)}) ` +
            'AND (PermissionsViewAllRecords = true OR PermissionsModifyAllRecords = true OR PermissionsDelete = true)'
        )
      : [];

    for (const agent of withUser) {
      const external = isCustomerFacing(agent.AgentType);
      const who = external ? 'Customer-facing agent' : 'Agent';
      const userName = agent.BotUser?.Username ?? agent.BotUserId ?? '';
      const profile = agent.BotUser?.Profile?.Name ?? '';
      const mine = assignments.filter((a) => a.AssigneeId === agent.BotUserId);
      const mySets = new Set(mine.map((a) => a.PermissionSetId));
      const myObjects = objectPerms.filter((o) => mySets.has(o.ParentId));
      const sev = (customer: Severity, internal: Severity): Severity => (external ? customer : internal);

      const orgWide = mine.filter((a) => a.PermissionSet?.PermissionsModifyAllData || a.PermissionSet?.PermissionsViewAllData);
      const isAdminProfile = /system administrator/i.test(profile);
      if (orgWide.length > 0 || isAdminProfile) {
        const powers = [
          orgWide.some((a) => a.PermissionSet?.PermissionsModifyAllData) && 'Modify All Data',
          orgWide.some((a) => a.PermissionSet?.PermissionsViewAllData) && 'View All Data',
          isAdminProfile && 'System Administrator profile',
        ].filter(Boolean) as string[];
        findings.push({
          checkId: this.id,
          severity: sev('critical', 'high'),
          title: `${who} "${agent.MasterLabel}" runs with org-wide access (${powers.join(', ')})`,
          detail:
            `The agent runs as ${userName}${profile ? ` (${profile})` : ''}. Anything this user can read can end up in an AI answer, ` +
            'and a manipulated conversation (prompt injection) could make the agent read or change any record in the org.',
          recommendation:
            'Give the agent its own minimum-access user. Remove Modify All Data and View All Data, and grant only the objects and fields its topics and actions need.',
          affected: orgWide.map((a) => `Permission set: ${a.PermissionSet?.Label ?? a.PermissionSetId}`).concat(isAdminProfile ? [`Profile: ${profile}`] : []),
        });
      }

      const viewAll = myObjects.filter((o) => o.PermissionsViewAllRecords || o.PermissionsModifyAllRecords);
      if (viewAll.length > 0) {
        findings.push({
          checkId: this.id,
          severity: sev('high', 'medium'),
          title: `${who} "${agent.MasterLabel}" can see every record of ${new Set(viewAll.map((o) => o.SobjectType)).size} object(s)`,
          detail: 'View All or Modify All on an object bypasses sharing, so the agent can surface records the person talking to it should never see.',
          recommendation: 'Remove View All and Modify All from the agent user and rely on sharing rules to expose only the records it needs.',
          affected: [...new Set(viewAll.map((o) => `${o.SobjectType} (${o.PermissionsModifyAllRecords ? 'Modify All' : 'View All'})`))].sort(),
        });
      }

      const deletes = myObjects.filter((o) => o.PermissionsDelete);
      if (deletes.length > 0) {
        findings.push({
          checkId: this.id,
          severity: sev('medium', 'low'),
          title: `${who} "${agent.MasterLabel}" can delete records of ${new Set(deletes.map((o) => o.SobjectType)).size} object(s)`,
          detail: 'Agents rarely need to delete data. If an action or a manipulated conversation triggers a delete, the data is lost.',
          recommendation: 'Remove Delete from the agent user, or require a human approval step before any destructive action.',
          affected: [...new Set(deletes.map((o) => o.SobjectType))].sort(),
        });
      }
    }
    return findings;
  },
};
