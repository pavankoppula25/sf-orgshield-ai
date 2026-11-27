import { Finding, SecurityCheck } from '../types.js';

/** Public endpoints of popular AI model providers. */
export const AI_PROVIDERS: Array<{ provider: string; pattern: RegExp }> = [
  { provider: 'OpenAI', pattern: /api\.openai\.com/i },
  { provider: 'Azure OpenAI', pattern: /[a-z0-9-]+\.openai\.azure\.com/i },
  { provider: 'Anthropic', pattern: /api\.anthropic\.com/i },
  { provider: 'Google Gemini', pattern: /generativelanguage\.googleapis\.com/i },
  { provider: 'Google Vertex AI', pattern: /aiplatform\.googleapis\.com/i },
  { provider: 'Amazon Bedrock', pattern: /bedrock(-runtime)?\.[a-z0-9-]+\.amazonaws\.com/i },
  { provider: 'Cohere', pattern: /api\.cohere\.(ai|com)/i },
  { provider: 'Mistral', pattern: /api\.mistral\.ai/i },
  { provider: 'Groq', pattern: /api\.groq\.com/i },
  { provider: 'Hugging Face', pattern: /(api-inference\.)?huggingface\.co/i },
  { provider: 'DeepSeek', pattern: /api\.deepseek\.com/i },
  { provider: 'Perplexity', pattern: /api\.perplexity\.ai/i },
  { provider: 'xAI', pattern: /api\.x\.ai/i },
  { provider: 'Together AI', pattern: /api\.together\.(xyz|ai)/i },
];

export function detectProviders(text: string | null | undefined): string[] {
  if (!text) return [];
  return AI_PROVIDERS.filter((p) => p.pattern.test(text)).map((p) => p.provider);
}

interface RemoteSiteRow extends Record<string, unknown> {
  SiteName: string;
  EndpointUrl: string;
  IsActive: boolean;
}
interface NamedCredentialRow extends Record<string, unknown> {
  DeveloperName: string;
  Endpoint: string | null;
}
interface CspRow extends Record<string, unknown> {
  DeveloperName: string;
  EndpointUrl: string;
  IsActive: boolean;
}
interface ApexRow extends Record<string, unknown> {
  Name: string;
  Body: string | null;
}

const BYPASS =
  'Data sent this way goes straight to the provider and skips the Einstein Trust Layer, so there is no Salesforce data masking, ' +
  'no zero-retention agreement through Salesforce, and no Salesforce audit trail of what was sent.';

export const shadowAiCheck: SecurityCheck = {
  id: 'ai-shadow',
  name: 'Direct connections to outside AI services',
  category: 'ai',
  description: 'Finds remote sites, named credentials, CSP trusted sites and Apex code that call AI providers directly.',
  async run(q) {
    const findings: Finding[] = [];
    let sourcesRead = 0;

    const connections: string[] = [];
    if (q.toolingQuery) {
      try {
        const sites = await q.toolingQuery<RemoteSiteRow>('SELECT SiteName, EndpointUrl, IsActive FROM RemoteProxy');
        sourcesRead++;
        for (const s of sites) {
          for (const p of detectProviders(s.EndpointUrl)) connections.push(`Remote Site "${s.SiteName}" → ${p}${s.IsActive ? '' : ' (inactive)'}`);
        }
      } catch {
        // Not readable for this user.
      }
    }
    try {
      const creds = await q.query<NamedCredentialRow>('SELECT DeveloperName, Endpoint FROM NamedCredential');
      sourcesRead++;
      for (const c of creds) {
        for (const p of detectProviders(c.Endpoint)) connections.push(`Named Credential "${c.DeveloperName}" → ${p}`);
      }
    } catch {
      // Not readable for this user.
    }
    if (connections.length > 0) {
      findings.push({
        checkId: this.id,
        severity: 'high',
        title: `${connections.length} connection(s) let Apex send data to outside AI services`,
        detail: BYPASS,
        recommendation:
          'Confirm each connection is approved, has a data processing agreement with zero data retention, and never receives personal data. ' +
          'Prefer calling models through Einstein Studio (bring your own model) so the Trust Layer applies.',
        affected: connections.sort(),
      });
    }

    try {
      const classes = await q.query<ApexRow>('SELECT Name, Body FROM ApexClass WHERE NamespacePrefix = null');
      sourcesRead++;
      const callers = classes
        .map((c) => ({ name: c.Name, providers: detectProviders(c.Body) }))
        .filter((c) => c.providers.length > 0)
        .map((c) => `${c.name} → ${c.providers.join(', ')}`);
      if (callers.length > 0) {
        findings.push({
          checkId: this.id,
          severity: 'high',
          title: `${callers.length} Apex class(es) call outside AI services directly`,
          detail: `${BYPASS} Code can send any record it can read, often in system mode.`,
          recommendation:
            'Review what each class sends, strip personal and confidential fields before the callout, log every call, and add tests that assert no sensitive fields leave the org.',
          affected: callers.sort(),
        });
      }
    } catch {
      // Not readable for this user.
    }

    try {
      const csp = await q.query<CspRow>('SELECT DeveloperName, EndpointUrl, IsActive FROM CspTrustedSite');
      sourcesRead++;
      const browser = csp.flatMap((c) => detectProviders(c.EndpointUrl).map((p) => `CSP Trusted Site "${c.DeveloperName}" → ${p}${c.IsActive ? '' : ' (inactive)'}`));
      if (browser.length > 0) {
        findings.push({
          checkId: this.id,
          severity: 'medium',
          title: `${browser.length} CSP trusted site(s) let browser code call outside AI services`,
          detail: `Lightning components can send what is on the user's screen to these providers. ${BYPASS}`,
          recommendation: 'Remove the trusted site unless a reviewed component needs it, and make sure that component never sends personal data.',
          affected: browser.sort(),
        });
      }
    } catch {
      // Not readable for this user.
    }

    if (sourcesRead === 0) {
      throw new Error('Could not read remote sites, named credentials, Apex classes or CSP trusted sites.');
    }
    return findings;
  },
};
