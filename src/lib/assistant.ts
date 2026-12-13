// AI Security Assistant: answers questions about one scan using Gemini (hosted, so no RAM cost on the server).
// "RAG" here = we retrieve the relevant rows of this scan from our database and put them in the prompt.
const GEMINI_MODEL = process.env.GEMINI_MODEL ?? 'gemini-3.5-flash-lite';
const GEMINI_URL = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
const TOP_N = 25;

export type ChatMessage = { role: 'user' | 'assistant'; content: string };

export type ScanVuln = {
  vulnerabilityId: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion: string | null;
  severity: string;
  title: string | null;
  riskScore: number | null;
  riskReasons: string[];
  attackType: string | null;
};

// vulns must already be sorted by risk (highest first), as the scan route returns them.
export function buildContext(image: string, vulns: ScanVuln[], question: string): string {
  const counts: Record<string, number> = {};
  for (const v of vulns) counts[v.severity] = (counts[v.severity] ?? 0) + 1;

  // The riskiest CVEs, plus any CVE the user names even if it is further down the list.
  const named = new Set((question.match(/CVE-\d{4}-\d+/gi) ?? []).map((id) => id.toUpperCase()));
  const picked = vulns.filter((v, i) => i < TOP_N || named.has(v.vulnerabilityId.toUpperCase()));

  // One line per CVE, columns in the same order as the header below.
  const rows = picked.map((item) => {
    const versions = `${item.pkgName} ${item.installedVersion} -> ${item.fixedVersion ?? 'no fix yet'}`;
    const risk = item.riskScore != null ? `exploit risk ${Math.round(item.riskScore * 100)}%` : 'risk not scored';
    const attackType = item.attackType ?? 'attack type unknown';
    const why = item.riskReasons.length ? `why: ${item.riskReasons.join('; ')}` : '';

    return [item.vulnerabilityId, versions, item.severity, risk, attackType, item.title ?? '', why].join(' | ');
  });

  return [
    `Image: ${image}`,
    `Total vulnerabilities: ${vulns.length} (${Object.entries(counts).map(([s, n]) => `${s}: ${n}`).join(', ')})`,
    `Riskiest first (CVE | package installed -> fixed | severity | exploit risk | attack type | title | why):`,
    ...rows,
  ].join('\n');
}

const SYSTEM = `You are DockerGuard's Security Assistant. Explain container security problems in simple English for beginners.
Use the scan data below as your source of truth for facts about this image (CVEs, packages, versions, scores); never
invent CVEs or versions that are not in it. For advice (e.g. which newer or smaller base image to use, Docker best
practices) use your general knowledge, and say it is general advice.
Keep answers short (under 150 words unless asked for more). Reply in plain text: no markdown, no ** or #. When suggesting a fix, be concrete: which package to upgrade
to which version, or which newer/smaller base image to use. "Exploit risk" comes from DockerGuard's ML model trained on
CISA's list of actually-exploited CVEs.`;

export async function askAssistant(image: string, vulns: ScanVuln[], messages: ChatMessage[]): Promise<string> {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new Error('GEMINI_API_KEY is not set');

  const question = messages[messages.length - 1].content;
  const instructions = `${SYSTEM}\n\n${buildContext(image, vulns, question)}`;
  // Gemini calls the assistant's turns "model" instead of "assistant".
  const chat = messages.map((message) => ({
    role: message.role === 'assistant' ? 'model' : 'user',
    parts: [{ text: message.content }],
  }));

  const res = await fetch(GEMINI_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
    body: JSON.stringify({ systemInstruction: { parts: [{ text: instructions }] }, contents: chat }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`Gemini returned HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);

  const data = (await res.json()) as { candidates?: { content?: { parts?: { text?: string }[] } }[] };
  const reply = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('').trim();
  if (!reply) throw new Error('Gemini returned no answer');
  return reply;
}
