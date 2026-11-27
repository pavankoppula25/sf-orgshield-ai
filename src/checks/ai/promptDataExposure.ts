import { Finding, SecurityCheck, Severity } from '../types.js';

/** What kind of sensitive data a field name suggests, most serious first. */
export const SENSITIVE_PATTERNS: Array<{ kind: string; severity: Severity; pattern: RegExp }> = [
  { kind: 'Credential', severity: 'high', pattern: /password|passcode|secret|api_?key|access_?token|private_?key/ },
  { kind: 'Government ID', severity: 'high', pattern: /ssn|social_?security|national_?id|tax_?id|taxpayer|passport|drivers?_?licen[cs]e/ },
  { kind: 'Payment card', severity: 'high', pattern: /credit_?card|card_?number|cvv|cvc/ },
  { kind: 'Health', severity: 'high', pattern: /diagnos|medical|health|patient|medication|prescription|icd_?10|allerg|treatment/ },
  { kind: 'Financial account', severity: 'medium', pattern: /account_?number|acct_?num|routing|iban|swift_?code|bank_?account/ },
  { kind: 'Date of birth', severity: 'medium', pattern: /birth_?date|date_?of_?birth|(^|_)dob($|_)/ },
  { kind: 'Financial', severity: 'medium', pattern: /salary|income|credit_?score|net_?worth/ },
];

const SENSITIVE_CLASSIFICATIONS = new Set(['confidential', 'restricted', 'missioncritical']);

/** Classifies a field API name such as SSN__c or Contact.Birthdate. Returns null when nothing matches. */
export function classifyFieldName(fieldPath: string): { kind: string; severity: Severity } | null {
  const last = fieldPath.split('.').pop() ?? '';
  const name = last.replace(/__c$/i, '').replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase();
  for (const p of SENSITIVE_PATTERNS) {
    if (p.pattern.test(name)) return { kind: p.kind, severity: p.severity };
  }
  return null;
}

/** Merge fields such as {!$Input:Contact.SSN__c} or {!$RecordSnapshot:Case.Account.Name}. */
export function extractMergeFields(content: string): Array<{ variable: string; path: string }> {
  const found: Array<{ variable: string; path: string }> = [];
  const re = /\{!\$(?:Input|RecordSnapshot):([A-Za-z0-9_]+)\.([A-Za-z0-9_.]+)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    found.push({ variable: m[1], path: m[2] });
  }
  return found;
}

/** The Metadata API returns a single object instead of a one-element array. */
function asArray<T>(value: T | T[] | undefined | null): T[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

interface TemplateInput {
  apiName?: string;
  definition?: string;
}
interface TemplateVersion {
  content?: string;
  status?: string;
  inputs?: TemplateInput | TemplateInput[];
  templateDataProviders?: { definition?: string } | Array<{ definition?: string }>;
}
interface Template extends Record<string, unknown> {
  fullName?: string;
  masterLabel?: string;
  templateVersions?: TemplateVersion | TemplateVersion[];
}

interface FieldDefRow extends Record<string, unknown> {
  QualifiedApiName: string;
  SecurityClassification?: string | null;
  ComplianceGroup?: string | null;
}

const RANK: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const promptDataExposureCheck: SecurityCheck = {
  id: 'ai-prompt-data',
  name: 'Sensitive data in prompt templates',
  category: 'ai',
  description: 'Finds Prompt Builder templates that pull sensitive fields into what is sent to the LLM.',
  async run(q) {
    if (!q.listMetadata || !q.readMetadata) {
      throw new Error('Metadata API access is needed to read prompt templates.');
    }
    const names = await q.listMetadata('GenAiPromptTemplate');
    if (names.length === 0) {
      return [
        { checkId: this.id, severity: 'info', title: 'No custom prompt templates found', detail: 'Prompt Builder has no custom templates in this org.', recommendation: 'Nothing to do.' },
      ];
    }

    const templates: Template[] = [];
    for (let i = 0; i < names.length; i += 10) {
      templates.push(...((await q.readMetadata('GenAiPromptTemplate', names.slice(i, i + 10))) as Template[]));
    }

    // Data classification set in Setup, looked up once per object.
    const classificationCache = new Map<string, Map<string, FieldDefRow>>();
    const classificationOf = async (object: string, field: string): Promise<FieldDefRow | undefined> => {
      if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(object)) return undefined;
      if (!classificationCache.has(object)) {
        const map = new Map<string, FieldDefRow>();
        try {
          const rows = await q.query<FieldDefRow>(
            `SELECT QualifiedApiName, SecurityClassification, ComplianceGroup FROM FieldDefinition WHERE EntityDefinition.QualifiedApiName = '${object}'`
          );
          rows.forEach((r) => map.set(r.QualifiedApiName.toLowerCase(), r));
        } catch {
          // Classification fields are optional; name patterns still apply.
        }
        classificationCache.set(object, map);
      }
      return classificationCache.get(object)?.get(field.toLowerCase());
    };

    const findings: Finding[] = [];
    const codeGrounded: string[] = [];

    for (const template of templates) {
      const label = template.masterLabel ?? template.fullName ?? 'Unnamed template';
      const hits = new Map<string, { kind: string; severity: Severity }>();

      for (const version of asArray(template.templateVersions)) {
        const objectOf = new Map<string, string>();
        for (const input of asArray(version.inputs)) {
          const m = /^SOBJECT:\/\/(\w+)/i.exec(input.definition ?? '');
          if (input.apiName && m) objectOf.set(input.apiName, m[1]);
        }
        for (const provider of asArray(version.templateDataProviders)) {
          const def = provider.definition ?? '';
          if (/^(apex|flow):\/\//i.test(def) && !codeGrounded.includes(`${label}: ${def}`)) codeGrounded.push(`${label}: ${def}`);
        }

        for (const { variable, path } of extractMergeFields(version.content ?? '')) {
          const object = objectOf.get(variable) ?? variable;
          const display = `${object}.${path}`;
          let hit = classifyFieldName(path);
          if (!path.includes('.')) {
            const def = await classificationOf(object, path);
            const classification = (def?.SecurityClassification ?? '').toLowerCase();
            if (def && (SENSITIVE_CLASSIFICATIONS.has(classification) || def.ComplianceGroup)) {
              const tag = [def.SecurityClassification, def.ComplianceGroup].filter(Boolean).join(', ');
              hit = hit ?? { kind: `Classified ${tag}`, severity: 'medium' };
            }
          }
          if (hit) hits.set(display, hit);
        }
      }

      if (hits.size > 0) {
        const worst = [...hits.values()].map((h) => h.severity).sort((a, b) => RANK.indexOf(a) - RANK.indexOf(b))[0];
        findings.push({
          checkId: this.id,
          severity: worst,
          title: `Prompt template "${label}" sends ${hits.size} sensitive field(s) to the LLM`,
          detail:
            'These fields are merged into the prompt text. Even with the Einstein Trust Layer, the model sees the values unless data masking covers them, ' +
            'and they can be repeated in the generated answer to whoever runs the template.',
          recommendation:
            'Remove fields the template does not need, confirm Trust Layer data masking covers the rest, and limit who has the Prompt Template User permission for it.',
          affected: [...hits.entries()].map(([f, h]) => `${f} (${h.kind})`).sort(),
        });
      }
    }

    if (codeGrounded.length > 0) {
      findings.push({
        checkId: this.id,
        severity: 'info',
        title: `${codeGrounded.length} prompt template grounding source(s) use Apex or Flow`,
        detail: 'Data returned by Apex or Flow grounding cannot be inspected statically and is merged into the prompt.',
        recommendation: 'Review what each class or Flow returns and make sure it excludes sensitive fields.',
        affected: codeGrounded.sort(),
      });
    }
    return findings;
  },
};
